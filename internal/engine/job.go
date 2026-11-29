package engine

import (
	"context"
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
}

// resolve is ReplicateJob's first step (§4.5, veho-multi-object.md §4.1): the
// source resolved into its objects, their part sizes, and the transfers of
// every object to every destination, recorded with the objects; the job is
// RUNNING. A job already resolved (a retry, a step run again) keeps its
// objects. A missing source is Permanent.
func (e *Engine) resolve(ctx context.Context, in JobInput) result {
	var (
		srcEP   uuid.UUID
		path    string
		state   string
		total   int
		drivers []string
	)
	if err := store.InTenant(ctx, e.worker, in.Tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "select source_endpoint_id, source_path, state, objects_total from veho.jobs where id = $1", in.Job).
			Scan(&srcEP, &path, &state, &total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `select distinct e.driver from veho.job_destinations d join veho.endpoints e on e.id = d.endpoint_id
			where d.job_id = $1`, in.Job)
		if err != nil {
			return err
		}
		drivers, err = pgx.CollectRows(rows, pgx.RowTo[string])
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
	_, src, err := e.open(ctx, in.Tenant, srcEP)
	if err != nil {
		return fail(err)
	}
	info, err := src.Stat(ctx, plugin.Ref{Key: path})
	_ = src.Close()
	if err != nil {
		if errors.Is(err, plugin.ErrNotFound) {
			return fail(plugin.Wrapf(plugin.Permanent, "engine: the source object %q does not exist", path))
		}
		return fail(drv(fmt.Errorf("stat the source: %w", err)))
	}
	objects := []object{{Size: info.Size, Version: info.Version}}
	caps := make([]plugin.Capabilities, 0, len(drivers))
	for _, name := range drivers {
		d, err := e.driver(name)
		if err != nil {
			return fail(err)
		}
		caps = append(caps, d.Capabilities())
	}
	var bytes int64
	for i := range objects {
		if objects[i].PartSize, err = partSize(objects[i].Size, int64(e.cfg.Engine.PartSizeMiB)<<20, caps); err != nil {
			return fail(err)
		}
		bytes += objects[i].Size
	}
	return check(store.InTenant(ctx, e.worker, in.Tenant, func(tx pgx.Tx) error {
		return e.record(ctx, tx, in, path, objects, bytes)
	}))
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
		if _, err := tx.Exec(ctx, `insert into veho.job_objects (tenant_id, job_id, object_no, key, phase, size, version, part_size, content_type, sha256)
			values (veho.current_tenant(), $1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			in.Job, i, o.Key, o.Phase, o.Size, o.Version, o.PartSize, o.ContentType, o.SHA256); err != nil {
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
	started := map[uuid.UUID]bool{}
	var running []dbos.WorkflowHandle[string]
	for n := 0; ; {
		ids := make([]uuid.UUID, 0, len(started))
		for t := range started {
			ids = append(ids, t)
		}
		next, err := runStep(ctx, "next", func(c context.Context) nextResult {
			return e.next(c, in, ids, e.cfg.Engine.JobWindow-len(running))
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
			h, err := dbos.RunWorkflow(ctx, e.transferWorkflow, TransferInput{Tenant: in.Tenant, Job: in.Job, Transfer: t},
				dbos.WithWorkflowID(TransferWorkflowID(t)+runSuffix(in.Run)),
				dbos.WithQueue(e.queues[QueueTransfer]), dbos.WithQueuePartitionKey(in.Tenant.String()))
			if err != nil {
				return "", fmt.Errorf("engine: start transfer %s: %w", t, err)
			}
			started[t] = true
			running = append(running, h)
		}
		if next.Open == 0 {
			break
		}
		if len(next.Start) > 0 {
			continue
		}
		if len(running) == 0 {
			break // open, but none to start: await finds out
		}
		// nothing to start until a transfer ends: wait for the oldest; a
		// transfer that ends in error or cancelled has its row set, and the
		// job's state does not depend on the workflow's outcome
		h := running[0]
		running = running[1:]
		if _, err := h.GetResult(); err != nil && ctx.Err() != nil {
			return "", err
		}
	}
	// GetResult also fails when DBOS cannot read the child's status (a
	// database failover): the job must not finalize while a transfer still
	// runs, or housekeeping would take its ended workflow for a zombie and
	// fail the transfer (found by AC-5)
	if _, err := runStep(ctx, "await", func(c context.Context) result { return e.await(c, in) }); err != nil {
		return "", err
	}
	_, err := runStep(ctx, "finalize", func(c context.Context) result { return e.finalize(c, in) })
	return "done", err
}

type idsResult struct {
	result
	IDs []uuid.UUID `json:"ids"`
}

type nextResult struct {
	result
	Start []uuid.UUID `json:"start"`
	Open  int         `json:"open"`
}

// next returns up to room transfers to start, not among started: at each
// destination still open, those of the lowest phase that has an object not
// yet copied there, the destinations served in turn; and the number of the
// job's transfers not terminal (veho-multi-object.md §4.2).
func (e *Engine) next(ctx context.Context, in JobInput, started []uuid.UUID, room int) nextResult {
	var out nextResult
	err := store.InTenant(ctx, e.worker, in.Tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "select count(*) from veho.transfers where job_id = $1 and state <> all($2)", in.Job, terminal).Scan(&out.Open); err != nil {
			return err
		}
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
	var copies int
	if err := store.InTenant(ctx, e.worker, in.Tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "select state, copies_done from veho.jobs where id = $1", in.Job).Scan(&state, &copies)
	}); err != nil {
		slog.WarnContext(ctx, "cannot read the settled job", "tenant_id", in.Tenant.String(), "job_id", in.Job.String(), "error", err)
		return
	}
	e.audit.Emit(ctx, audit.Event{Action: "JOB_SETTLED", Outcome: audit.Success, TenantID: in.Tenant.String(), ResourceType: "job",
		ResourceID: in.Job.String(), JobID: in.Job.String(), WorkflowID: JobWorkflowID(in.Job) + runSuffix(in.Run),
		Details: map[string]any{"state": state, "copies": copies}})
}
