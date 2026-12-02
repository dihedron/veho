package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"
	"uuid"

	"github.com/dbos-inc/dbos-transact-golang/dbos"
	"github.com/dihedron/veho/internal/audit"
	"github.com/dihedron/veho/internal/store"
	"github.com/dihedron/veho/pkg/plugin"
	"github.com/jackc/pgx/v5"
)

// object is one object of a job (veho-multi-object.md §3).
type object struct {
	Key         string
	Phase       int
	Size        int64
	Version     string
	PartSize    int64
	ContentType string
	SHA256      string
	Data        []byte // made by the expansion (veho-oci.md §12)
}

// maxInlineTotal is the most bytes of inline objects in one job.
const maxInlineTotal = 16 << 20

// resolve is ReplicateJob's first step (§4.5, veho-multi-object.md §4.1): the
// source resolved into its objects, checked against the tenant's quotas and
// the destinations' keys, their part sizes, and the transfers of every object
// to every destination, recorded with the objects; the job is RUNNING. A job
// already resolved (a retry, a step run again) keeps its objects. A missing
// source is Permanent.
func (e *Engine) resolve(ctx context.Context, in JobInput) result {
	var (
		srcEP  uuid.UUID
		path   string
		state  string
		total  int
		q      Quotas
		opts   SourceOptions
		format string
		dests  []destination
	)
	if err := store.InTenant(ctx, e.worker, in.Tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `select j.source_endpoint_id, j.source_path, j.state, j.objects_total, t.quotas, j.source_options, j.source_format
			from veho.jobs j join veho.tenants t on t.id = j.tenant_id where j.id = $1`, in.Job).
			Scan(&srcEP, &path, &state, &total, &q, &opts, &format); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `select e.name, e.driver, e.config from veho.job_destinations d
			join veho.endpoints e on e.id = d.endpoint_id where d.job_id = $1 order by d.dest_no`, in.Job)
		if err != nil {
			return err
		}
		dests, err = pgx.CollectRows(rows, pgx.RowToStructByPos[destination])
		return err
	}); err != nil {
		return fail(err)
	}
	if state != "ACCEPTED" && state != "RUNNING" {
		return result{Done: true}
	}
	if total > 0 {
		return check(store.InTenant(ctx, e.worker, in.Tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "update veho.jobs set state = 'RUNNING', updated_at = now() where id = $1 and state in ('ACCEPTED', 'RUNNING')", in.Job)
			return err
		}))
	}
	pinned, objects, err := e.expand(ctx, in, srcEP, path, format, plugin.ExpandOptions{Max: q.objects(),
		Platforms: opts.Platforms, Referrers: opts.Referrers, RefName: opts.RefName})
	if err != nil {
		return fail(err)
	}
	if err := e.fits(ctx, q, dests, objects); err != nil {
		return fail(err)
	}
	caps := make([]plugin.Capabilities, 0, len(dests))
	for _, d := range dests {
		drv, err := e.driver(d.Driver)
		if err != nil {
			return fail(err)
		}
		caps = append(caps, drv.Capabilities())
	}
	var bytes int64
	for i := range objects {
		if objects[i].PartSize, err = partSize(objects[i].Size, int64(e.cfg.Engine.PartSizeMiB)<<20, caps); err != nil {
			return fail(err)
		}
		bytes += objects[i].Size
	}
	return check(store.InTenant(ctx, e.worker, in.Tenant, func(tx pgx.Tx) error {
		return e.record(ctx, tx, in, pinned, objects, bytes)
	}))
}

// destination is a job's destination as resolve checks it.
type destination struct {
	Name, Driver string
	Config       []byte
}

// quotaExceeded is a job beyond one of its tenant's quotas (§4.5).
func quotaExceeded(quota, format string, args ...any) error {
	return plugin.Wrapf(plugin.Permanent, "engine: quota_exceeded: %s: "+format, append([]any{quota}, args...)...)
}

// fits checks the objects against the tenant's quotas and every
// destination's keys (veho-multi-object.md §2.2, §4.5).
func (e *Engine) fits(ctx context.Context, q Quotas, dests []destination, objects []object) error {
	if n := len(objects) * len(dests); n > q.transfers() {
		return quotaExceeded("max_transfers_per_job", "%d objects to %d destinations, the limit is %d transfers", len(objects), len(dests), q.transfers())
	}
	for _, o := range objects {
		if o.Size > q.size() {
			return quotaExceeded("max_object_size", "%q is %d bytes, the limit is %d", o.Key, o.Size, q.size())
		}
	}
	for _, d := range dests {
		keys, err := e.keysOf(ctx, d.Driver, d.Config)
		if err != nil {
			return err
		}
		for _, o := range objects {
			switch {
			case keys == plugin.KeysOCI && o.ContentType == "":
				return plugin.Wrapf(plugin.Permanent, "engine: the destination %q takes only OCI items: %q has no media type", d.Name, o.Key)
			case keys != plugin.KeysOCI && keys != plugin.KeysPaths && o.Key != "":
				return plugin.Wrapf(plugin.Permanent, "engine: the destination %q holds one object per path, not a set (%q)", d.Name, o.Key)
			}
		}
	}
	return nil
}

// keysOf is what the keys of an endpoint of driver, configured with cfg, are.
func (e *Engine) keysOf(ctx context.Context, driver string, cfg []byte) (string, error) {
	d, err := e.driver(driver)
	if err != nil {
		return "", err
	}
	if k, ok := d.(plugin.Keyer); ok {
		keys, err := k.KeysOf(ctx, cfg)
		if err != nil {
			return "", drv(fmt.Errorf("engine: the keys of a %s endpoint: %w", driver, err))
		}
		return keys, nil
	}
	return d.Capabilities().Keys, nil
}

// expand resolves the source path into at most opts.Max objects: the
// source's Expander's set, every key checked (MO-1), or the one object Stat
// names.
func (e *Engine) expand(ctx context.Context, in JobInput, srcEP uuid.UUID, path, format string, opts plugin.ExpandOptions) (string, []object, error) {
	limit := opts.Max
	ctx, cancel := context.WithTimeout(ctx, e.cfg.Engine.ResolveTimeout)
	defer cancel()
	_, src, err := e.open(ctx, in.Tenant, srcEP)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = src.Close() }()
	if format == "oci-layout" {
		return expandLayout(ctx, src, path, opts)
	}
	if x, ok := src.(plugin.Expander); ok {
		ex, err := x.Expand(ctx, plugin.Ref{Key: path}, opts)
		switch {
		case errors.Is(err, plugin.ErrSingle):
		case errors.Is(err, plugin.ErrTooMany):
			return "", nil, quotaExceeded("max_objects_per_job", "the source %q has more than %d objects", path, limit)
		case err != nil:
			return "", nil, drv(fmt.Errorf("expand the source: %w", err))
		case len(ex.Items) == 0:
			return "", nil, plugin.Wrapf(plugin.Permanent, "engine: the source %q has no objects", path)
		case len(ex.Items) > limit: // a driver that does not count
			return "", nil, quotaExceeded("max_objects_per_job", "the source %q has more than %d objects", path, limit)
		default:
			objects := make([]object, len(ex.Items))
			inline := 0
			for i, it := range ex.Items {
				if err := checkInline(it, &inline); err != nil {
					return "", nil, err
				}
				if err := plugin.ValidKey(it.Key); err != nil {
					return "", nil, plugin.Wrapf(plugin.Permanent, "engine: the source gives %v", err)
				}
				if it.SHA256 != "" && !isHex64(it.SHA256) {
					return "", nil, plugin.Wrapf(plugin.Permanent, "engine: the source gives the key %q a bad sha256", it.Key)
				}
				objects[i] = object{Key: it.Key, Phase: it.Phase, Size: it.Size, Version: it.Version, ContentType: it.ContentType, SHA256: it.SHA256, Data: it.Data}
			}
			return ex.Pinned, objects, nil
		}
	}
	info, err := src.Stat(ctx, plugin.Ref{Key: path})
	if err != nil {
		if errors.Is(err, plugin.ErrNotFound) {
			return "", nil, plugin.Wrapf(plugin.Permanent, "engine: the source object %q does not exist", path)
		}
		return "", nil, drv(fmt.Errorf("stat the source: %w", err))
	}
	return path, []object{{Size: info.Size, Version: info.Version}}, nil
}

// checkInline refuses an inline item that is too large, or whose size or
// digest is not its data's (veho-oci.md §12); total counts the job's bytes.
func checkInline(it plugin.Item, total *int) error {
	if it.Data == nil {
		return nil
	}
	*total += len(it.Data)
	sum := sha256.Sum256(it.Data)
	switch {
	case len(it.Data) > plugin.MaxInline || *total > maxInlineTotal:
		return plugin.Wrapf(plugin.Permanent, "engine: the source's object %q made by its expansion is too large", it.Key)
	case int64(len(it.Data)) != it.Size || (it.SHA256 != "" && it.SHA256 != hex.EncodeToString(sum[:])):
		return plugin.Wrapf(plugin.Permanent, "engine: the source's object %q made by its expansion is not its size or digest", it.Key)
	}
	return nil
}

// isHex64 is a lowercase hex SHA-256.
func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// record inserts the job's objects and their transfers, and sets the job
// RUNNING with its totals, in the caller's transaction.
func (e *Engine) record(ctx context.Context, tx pgx.Tx, in JobInput, pinned string, objects []object, bytes int64) error {
	tag, err := tx.Exec(ctx, `update veho.jobs set state = 'RUNNING', updated_at = now(), source_pinned = $2, objects_total = $3, bytes_total = $4
		where id = $1 and state in ('ACCEPTED', 'RUNNING') and objects_total = 0`, in.Job, pinned, len(objects), bytes)
	if err != nil || tag.RowsAffected() == 0 { // ended, or resolved meanwhile
		return err
	}
	for i, o := range objects {
		if _, err := tx.Exec(ctx, `insert into veho.job_objects (tenant_id, job_id, object_no, key, phase, size, version, part_size, content_type, sha256, data)
			values (veho.current_tenant(), $1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			in.Job, i, o.Key, o.Phase, o.Size, o.Version, o.PartSize, o.ContentType, o.SHA256, o.Data); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `insert into veho.transfers (id, tenant_id, job_id, dest_no, object_no, destination_endpoint_id, position, dest_path)
		select gen_random_uuid(), d.tenant_id, d.job_id, d.dest_no, o.object_no, d.endpoint_id, d.position, d.path
		from veho.job_destinations d join veho.job_objects o on o.job_id = d.job_id
		where d.job_id = $1 order by d.dest_no, o.object_no`, in.Job); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `update veho.job_destinations set objects_total = $2 where job_id = $1`, in.Job, len(objects))
	return err
}

// runSuffix is the suffix of the workflow IDs of run n.
func runSuffix(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("/retry-%d", n)
}

// jobWorkflow is ReplicateJob (§4.5): resolve the source, start the
// transfers that are not terminal, wait for them, finalize. The job's state
// is set by the transfers as they end (§4.3).
func (e *Engine) jobWorkflow(ctx dbos.Context, in JobInput) (string, error) {
	defer e.running(ctx)()
	unknown := 0
	for n := 0; ; n++ {
		r, err := runStep(ctx, "resolve", func(c context.Context) result { return e.resolve(c, in) })
		if err != nil {
			return "", err
		}
		if r.Done {
			return "done", nil
		}
		if !r.failed() {
			break
		}
		if r.Class == plugin.Unknown {
			unknown++
		}
		if r.Class != plugin.Transient && (r.Class != plugin.Unknown || unknown >= maxUnknown) {
			_, err := runStep(ctx, "fail", func(c context.Context) result { return e.failJob(c, in, r) })
			return "failed", err
		}
		if _, err := dbos.Sleep(ctx, backoff(in.Job.String(), n, 2*time.Second, 15*time.Minute)); err != nil {
			return "", err
		}
	}
	// the transfers, phase by phase at each destination, at most job_window
	// at once (veho-multi-object.md §4.2); the set started is rebuilt the
	// same way when DBOS replays the workflow, from the recorded steps
	self, err := dbos.GetWorkflowID(ctx)
	if err != nil {
		return "", err
	}
	started := map[uuid.UUID]bool{}
	for n := 0; ; {
		ids := make([]uuid.UUID, 0, len(started))
		for t := range started {
			ids = append(ids, t)
		}
		next, err := runStep(ctx, "next", func(c context.Context) nextResult {
			return e.next(c, in, ids, e.cfg.Engine.JobWindow)
		})
		if err != nil {
			return "", err
		}
		if next.failed() { // the database: look again
			if _, err := dbos.Sleep(ctx, backoff(in.Job.String(), n, time.Second, time.Minute)); err != nil {
				return "", err
			}
			n++
			continue
		}
		n = 0
		for _, t := range next.Start {
			_, err := dbos.RunWorkflow(ctx, e.transferWorkflow, TransferInput{Tenant: in.Tenant, Job: in.Job, Transfer: t, Parent: self},
				dbos.WithWorkflowID(TransferWorkflowID(t)+runSuffix(in.Run)),
				dbos.WithQueue(e.queues[QueueTransfer]), dbos.WithQueuePartitionKey(in.Tenant.String()))
			if err != nil {
				return "", fmt.Errorf("engine: start transfer %s: %w", t, err)
			}
			started[t] = true
		}
		if next.Open == 0 {
			break
		}
		if len(next.Start) > 0 {
			continue
		}
		if next.Running == 0 {
			break // open, but none to start or running: await finds out
		}
		// nothing to start until a transfer ends: wait for any to say so,
		// or look again after a while (a transfer that ended without
		// telling, cancelled by DBOS); a recorded step, replayed as such
		if _, err := dbos.Recv[string](ctx, topicEnded, recvWait); err != nil {
			if !errors.Is(err, dbos.ErrTimeout) {
				return "", err
			}
			// none told its end for a while: a transfer's workflow may have
			// ended without marking its row (fenced by DBOS after a pause,
			// found by the soak), which would be counted running forever;
			// once every open transfer's workflow has ended, this one ends
			// too and housekeeping repairs the job (§7)
			gone, err := runStep(ctx, "ended", func(c context.Context) result {
				done, err := e.settledOrEnded(c, in)
				return result{Done: done && err == nil}
			})
			if err != nil {
				return "", err
			}
			if gone.Done {
				break
			}
		}
	}
	// the job must not finalize while a transfer still runs, or
	// housekeeping would take its ended workflow for a zombie and fail the
	// transfer (found by AC-5)
	if _, err := runStep(ctx, "await", func(c context.Context) result { return e.await(c, in) }); err != nil {
		return "", err
	}
	_, err = runStep(ctx, "finalize", func(c context.Context) result { return e.finalize(c, in) })
	return "done", err
}

type idsResult struct {
	result
	IDs []uuid.UUID `json:"ids"`
}

type nextResult struct {
	result
	Start   []uuid.UUID `json:"start"`
	Open    int         `json:"open"`
	Running int         `json:"running"` // started and not terminal
}

// recvWait is the longest the job's workflow waits for a transfer to end
// before it looks again (a variable for the tests).
var recvWait = 30 * time.Second

// next returns up to window less those running transfers to start, not
// among started: at each
// destination still open, those of the lowest phase that has an object not
// yet copied there, the destinations served in turn; and the number of the
// job's transfers not terminal (veho-multi-object.md §4.2).
func (e *Engine) next(ctx context.Context, in JobInput, started []uuid.UUID, window int) nextResult {
	var out nextResult
	err := store.InTenant(ctx, e.worker, in.Tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `select count(*), count(*) filter (where id = any($3)) from veho.transfers
			where job_id = $1 and state <> all($2)`, in.Job, terminal, started).Scan(&out.Open, &out.Running); err != nil {
			return err
		}
		room := window - out.Running
		if room <= 0 || out.Open == 0 {
			return nil
		}
		rows, err := tx.Query(ctx, `with t as (
				select t.id, t.dest_no, t.object_no, t.state, o.phase from veho.transfers t
				join veho.job_objects o on o.job_id = t.job_id and o.object_no = t.object_no
				where t.job_id = $1),
			gate as (select dest_no, min(phase) as phase from t where state <> 'SUCCEEDED' group by dest_no)
			select t.id from t join gate g on g.dest_no = t.dest_no and g.phase = t.phase
			join veho.job_destinations d on d.job_id = $1 and d.dest_no = t.dest_no
			where t.state <> all($2) and d.state not in ('FAILED', 'CANCELLED') and t.id <> all($3)
			order by row_number() over (partition by t.dest_no order by t.object_no), t.dest_no
			limit $4`, in.Job, terminal, started, room)
		if err != nil {
			return err
		}
		out.Start, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err != nil {
		out.result = fail(err)
	}
	return out
}

// openTransfers lists the job's transfers that are not terminal.
func (e *Engine) openTransfers(ctx context.Context, in JobInput) idsResult {
	var out idsResult
	err := store.InTenant(ctx, e.worker, in.Tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "select id from veho.transfers where job_id = $1 and state <> all($2) order by id", in.Job, terminal)
		if err != nil {
			return err
		}
		out.IDs, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	if err != nil {
		out.result = fail(err)
	}
	return out
}

// failJob ends a job whose source cannot be read: FAILED, every transfer
// CANCELLED.
func (e *Engine) failJob(ctx context.Context, in JobInput, r result) result {
	errJSON, _ := json.Marshal(map[string]string{"class": r.Class.String(), "message": r.Err})
	err := store.InTenant(ctx, e.worker, in.Tenant, func(tx pgx.Tx) error {
		if err := lockJob(ctx, tx, in.Job, lockUpdate); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update veho.jobs set state = 'FAILED', last_error = $2, updated_at = now(), finished_at = now(), settled_at = now()
			where id = $1 and state in ('ACCEPTED', 'RUNNING')`, in.Job, errJSON); err != nil {
			return err
		}
		return stopJob(ctx, tx, in.Job)
	})
	if err != nil {
		return fail(err)
	}
	e.settled(ctx, in)
	return result{Done: true}
}

// awaitPoll is how often await looks at the job's transfers.
const awaitPoll = 5 * time.Second

// await returns once every transfer of the job is terminal, or once every
// open one's workflow has ended (housekeeping then repairs them). Errors,
// such as a database that fails over, only make it look again.
func (e *Engine) await(ctx context.Context, in JobInput) result {
	for {
		if done, err := e.settledOrEnded(ctx, in); err == nil && done {
			return result{}
		} else if err != nil {
			slog.WarnContext(ctx, "waiting for the job's transfers", "tenant_id", in.Tenant, "job_id", in.Job, "error", err)
		}
		select {
		case <-ctx.Done():
			return fail(ctx.Err())
		case <-time.After(awaitPoll):
		}
	}
}

// settledOrEnded is true when no transfer of the job is open, or when the
// workflows of every open one have ended.
func (e *Engine) settledOrEnded(ctx context.Context, in JobInput) (bool, error) {
	ids := e.openTransfers(ctx, in)
	if ids.failed() {
		return false, errors.New(ids.Err)
	}
	for _, t := range ids.IDs {
		ws, err := dbos.ListWorkflows(e.dbos, dbos.WithFilterWorkflowIDPrefix(TransferWorkflowID(t)),
			dbos.WithFilterLoadInput(false), dbos.WithFilterLoadOutput(false))
		if err != nil {
			return false, err
		}
		for _, w := range ws {
			if !ended(w.Status) {
				return false, nil
			}
		}
	}
	return true, nil
}

// finalize records the job's settlement in the audit log.
func (e *Engine) finalize(ctx context.Context, in JobInput) result {
	e.settled(ctx, in)
	return result{}
}

// settled audits the job's outcome.
func (e *Engine) settled(ctx context.Context, in JobInput) {
	var state string
	var copies, objects int
	if err := store.InTenant(ctx, e.worker, in.Tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select state, copies_done, objects_total from veho.jobs where id = $1", in.Job).Scan(&state, &copies, &objects)
	}); err != nil {
		slog.WarnContext(ctx, "cannot read the settled job", "tenant_id", in.Tenant.String(), "job_id", in.Job.String(), "error", err)
		return
	}
	e.audit.Emit(ctx, audit.Event{Action: "JOB_SETTLED", Outcome: audit.Success, TenantID: in.Tenant.String(), ResourceType: "job",
		ResourceID: in.Job.String(), JobID: in.Job.String(), WorkflowID: JobWorkflowID(in.Job) + runSuffix(in.Run),
		Details: map[string]any{"state": state, "copies": copies, "objects": objects}})
}
