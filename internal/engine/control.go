package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/dbos-inc/dbos-transact-golang/dbos"
	"github.com/dihedron/veho/internal/audit"
	"github.com/dihedron/veho/internal/store"
	"github.com/jackc/pgx/v5"
)

// ErrState refuses an action the job's state does not allow (409).
var ErrState = errors.New("not allowed in the job's state")

// Cancel requests that a job stop (§4.6, FR-15): the transfers not running
// end CANCELLED at once, the others at their next batch; the job is
// CANCELLED when all are. Cancelling a cancelled job does nothing.
func (e *Engine) Cancel(ctx context.Context, tenant, job uuid.UUID) error {
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		var state string
		if err := tx.QueryRow(ctx, "select state from veho.jobs where id = $1 for update", job).Scan(&state); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		switch state {
		case "CANCELLED":
			return nil
		case "SUCCEEDED", "FAILED":
			return fmt.Errorf("%w: %s", ErrState, state)
		}
		if _, err := tx.Exec(ctx, "update veho.jobs set cancel_requested = true, updated_at = now() where id = $1", job); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update veho.transfers set state = 'CANCELLED', finished_at = now(), fence = fence + 1, lease_owner = null, lease_expires_at = null
			where job_id = $1 and state in ('PENDING', 'RETRY_WAIT')`, job); err != nil {
			return err
		}
		// a destination with nothing running settles now, even unresolved
		if _, err := tx.Exec(ctx, "update veho.job_destinations set stopped = true where job_id = $1 and state not in ('SUCCEEDED', 'FAILED')", job); err != nil {
			return err
		}
		return e.decide(ctx, tx, job)
	})
	e.emitJob(ctx, "JOB_CANCEL", tenant, job, err, nil)
	if err != nil {
		return fmt.Errorf("engine: cancel: %w", err)
	}
	return nil
}

// Retry restarts the failed and cancelled transfers of a FAILED job as a
// new run of ReplicateJob, in one transaction (§4.6, FR-15).
func (e *Engine) Retry(ctx context.Context, tenant, job uuid.UUID) error {
	run := 0
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		var state string
		if err := tx.QueryRow(ctx, "select state from veho.jobs where id = $1 for update", job).Scan(&state); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if state != "FAILED" {
			return fmt.Errorf("%w: %s", ErrState, state)
		}
		if err := tx.QueryRow(ctx, "select count(*) from dbos.workflow_status where workflow_uuid like $1", JobWorkflowID(job)+"%").Scan(&run); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update veho.transfers set state = 'PENDING', attempt = 0, adoptions = 0, rewinds = 0, bytes_done = 0, resume_token = null,
			last_error = null, started_at = null, finished_at = null, fence = fence + 1, lease_owner = null, lease_expires_at = null
			where job_id = $1 and state in ('FAILED', 'CANCELLED')`, job); err != nil {
			return err
		}
		// the objects stay as resolved, their digests too (veho-multi-object.md §4.4)
		if _, err := tx.Exec(ctx, "update veho.job_destinations set stopped = false where job_id = $1", job); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update veho.jobs set state = 'RUNNING', cancel_requested = false, last_error = null,
			satisfied_at = null, completed_at = null, settled_at = null, finished_at = null, updated_at = now(),
			deadline_at = now() + (deadline_at - created_at) where id = $1`, job); err != nil {
			return err
		}
		_, err := dbos.Enqueue[string](e.dbos, QueueJobs, WorkflowJob, JobInput{Tenant: tenant, Job: job, Run: run},
			dbos.WithEnqueueWorkflowID(JobWorkflowID(job)+runSuffix(run)),
			dbos.WithEnqueueQueuePartitionKey(tenant.String()),
			dbos.WithEnqueueTransaction(tx))
		return err
	})
	e.emitJob(ctx, "JOB_RETRY", tenant, job, err, map[string]int{"run": run})
	if err != nil {
		return fmt.Errorf("engine: retry: %w", err)
	}
	return nil
}

func (e *Engine) emitJob(ctx context.Context, action string, tenant, job uuid.UUID, err error, details any) {
	ev := audit.Event{Action: action, Outcome: audit.Success, TenantID: tenant.String(), ResourceType: "job", ResourceID: job.String(), JobID: job.String(), Details: details}
	if err != nil {
		ev.Outcome, ev.Details = audit.Failed, map[string]string{"error": err.Error()}
	}
	e.audit.Emit(ctx, ev)
}

// JobStatus is what Status shows (FR-14).
type JobStatus struct {
	ID             uuid.UUID
	State          string
	SourceEndpoint string
	SourcePath     string
	SourceSize     *int64
	SourceVersion  string
	// SourcePinned and Objects are what resolve found (veho-multi-object.md §3).
	SourcePinned  string
	Objects       int
	SourceFormat  string
	SourceOptions SourceOptions
	Labels        map[string]string
	Copies        int
	Destinations  int
	CreatedAt     time.Time
	UpdatedAt     time.Time
	DeadlineAt    time.Time
	SatisfiedAt   *time.Time
	CompletedAt   *time.Time
	SettledAt     *time.Time
	LastError     json.RawMessage
	PolicyName    *string // the stored policy, if any
	PolicyVersion *int
	// Dests are the destinations' progress; Status only.
	Dests []DestinationStatus
	// BytesDone and BytesTotal are the job's progress over all its
	// destinations, an object succeeded counting whole, as Dests sum them.
	BytesDone, BytesTotal int64
}

// DestinationStatus is one destination's progress (veho-multi-object.md §5).
type DestinationStatus struct {
	Endpoint   string
	Path       string
	Position   map[string]string
	State      string
	Phase      int // the lowest phase not yet copied there
	Succeeded  int
	Failed     int
	Total      int
	BytesDone  int64 // an object succeeded counts whole, skipped or not
	BytesTotal int64
	LastError  json.RawMessage
}

// TransferStatus is the progress of one object to one destination.
type TransferStatus struct {
	ID          uuid.UUID
	Endpoint    string
	Path        string
	Position    map[string]string
	State       string
	BytesDone   int64
	BytesTotal  *int64
	Attempt     int
	LastError   json.RawMessage
	FinishedAt  *time.Time
	Destination int
	ObjectNo    int
	Object      string
	Skipped     string
}

const jobColumns = `j.id, j.state, e.name, j.source_path, case when j.objects_total > 0 then j.bytes_total end,
	coalesce((select o.version from veho.job_objects o where o.job_id = j.id and j.objects_total = 1), ''),
	coalesce(j.source_pinned, ''), j.objects_total, j.source_format, j.source_options,
	j.labels, j.copies_done, (select count(*)::int from veho.job_destinations d where d.job_id = j.id), j.created_at, j.updated_at, j.deadline_at, j.satisfied_at, j.completed_at, j.settled_at, j.last_error,
	(select p.name from veho.policies p where p.id = j.policy_ref), (select p.version from veho.policies p where p.id = j.policy_ref),
	coalesce((select sum(case when t.state = 'SUCCEEDED' then o.size else t.bytes_done end) from veho.transfers t
		join veho.job_objects o on o.job_id = t.job_id and o.object_no = t.object_no where t.job_id = j.id), 0)::bigint,
	coalesce(j.bytes_total, 0) * (select count(*) from veho.job_destinations d where d.job_id = j.id)`

func scanJob(row pgx.Row, s *JobStatus) error {
	return row.Scan(&s.ID, &s.State, &s.SourceEndpoint, &s.SourcePath, &s.SourceSize, &s.SourceVersion, &s.SourcePinned, &s.Objects, &s.SourceFormat, &s.SourceOptions, &s.Labels, &s.Copies, &s.Destinations,
		&s.CreatedAt, &s.UpdatedAt, &s.DeadlineAt, &s.SatisfiedAt, &s.CompletedAt, &s.SettledAt, &s.LastError, &s.PolicyName, &s.PolicyVersion,
		&s.BytesDone, &s.BytesTotal)
}

// Status returns a job and its destinations.
func (e *Engine) Status(ctx context.Context, tenant, job uuid.UUID) (JobStatus, error) {
	var s JobStatus
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		err := scanJob(tx.QueryRow(ctx, "select "+jobColumns+" from veho.jobs j join veho.endpoints e on e.id = j.source_endpoint_id where j.id = $1", job), &s)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		// one pass over the transfers, grouped by destination (the index
		// transfers_job_dest_state)
		rows, err := tx.Query(ctx, `select e.name, d.path, d.position, d.state,
				coalesce(min(o.phase) filter (where t.state <> 'SUCCEEDED'), 0),
				d.objects_succeeded, d.objects_failed, d.objects_total,
				coalesce(sum(case when t.state = 'SUCCEEDED' then o.size else t.bytes_done end), 0)::bigint, j.bytes_total,
				(array_agg(t.last_error order by t.finished_at desc nulls last) filter (where t.last_error is not null))[1]
			from veho.job_destinations d join veho.jobs j on j.id = d.job_id join veho.endpoints e on e.id = d.endpoint_id
			left join veho.transfers t on t.job_id = d.job_id and t.dest_no = d.dest_no
			left join veho.job_objects o on o.job_id = t.job_id and o.object_no = t.object_no
			where d.job_id = $1 group by d.job_id, d.dest_no, e.name, j.bytes_total order by d.dest_no`, job)
		if err != nil {
			return err
		}
		s.Dests, err = pgx.CollectRows(rows, pgx.RowToStructByPos[DestinationStatus])
		return err
	})
	if err != nil {
		return JobStatus{}, fmt.Errorf("engine: status: %w", err)
	}
	return s, nil
}

// TransferFilter selects transfers for ListTransfers (veho-multi-object.md §5).
type TransferFilter struct {
	// Destination is an index in the policy or an endpoint's name.
	Destination string
	State       string
	// Written: true, only the objects veho wrote; false, only those skipped.
	Written *bool
	Limit   int // at most 1000; 0 is 100
	Cursor  string
}

// pageLimit is limit, 100 by default, at most 1000.
func pageLimit(limit int) int {
	if limit <= 0 {
		return 100
	}
	return min(limit, 1000)
}

// jobExists is ErrNotFound for a job the tenant does not have.
func jobExists(ctx context.Context, tx pgx.Tx, job uuid.UUID) error {
	var one int
	if err := tx.QueryRow(ctx, "select 1 from veho.jobs where id = $1", job).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	return nil
}

// ListTransfers returns a page of the job's transfers, by destination then
// object, and the cursor of the next page ("" at the end).
func (e *Engine) ListTransfers(ctx context.Context, tenant, job uuid.UUID, f TransferFilter) ([]TransferStatus, string, error) {
	limit := pageLimit(f.Limit)
	q := `select t.id, e.name, t.dest_path, t.position, t.state, t.bytes_done, t.bytes_total, t.attempt, t.last_error, t.finished_at,
			t.dest_no, t.object_no, o.key, t.skipped
		from veho.transfers t join veho.endpoints e on e.id = t.destination_endpoint_id
		join veho.job_objects o on o.job_id = t.job_id and o.object_no = t.object_no where t.job_id = $1`
	args := []any{job}
	arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	if f.Destination != "" {
		if n, err := strconv.Atoi(f.Destination); err == nil {
			q += " and t.dest_no = " + arg(n)
		} else {
			q += " and e.name = " + arg(f.Destination)
		}
	}
	if f.State != "" {
		q += " and t.state = " + arg(f.State)
	}
	if f.Written != nil {
		q += " and t.state = 'SUCCEEDED' and (t.skipped = '') = " + arg(*f.Written)
	}
	if f.Cursor != "" {
		d, o, ok := strings.Cut(f.Cursor, ".")
		dn, err1 := strconv.Atoi(d)
		on, err2 := strconv.Atoi(o)
		if !ok || err1 != nil || err2 != nil {
			return nil, "", fmt.Errorf("engine: %w: cursor", ErrInvalid)
		}
		q += " and (t.dest_no, t.object_no) > (" + arg(dn) + ", " + arg(on) + ")"
	}
	q += " order by t.dest_no, t.object_no limit " + arg(limit+1)
	var out []TransferStatus
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		if err := jobExists(ctx, tx, job); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[TransferStatus])
		return err
	})
	if err != nil {
		return nil, "", fmt.Errorf("engine: transfers: %w", err)
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = fmt.Sprintf("%d.%d", out[limit-1].Destination, out[limit-1].ObjectNo)
	}
	return out, next, nil
}

// ObjectStatus is one object of a job (veho-multi-object.md §5).
type ObjectStatus struct {
	No          int
	Key         string
	Phase       int
	Size        int64
	Version     string
	ContentType string
	SHA256      string
	Digest      string
}

// ListObjects returns a page of the job's objects, in expansion order, and
// the cursor of the next page ("" at the end).
func (e *Engine) ListObjects(ctx context.Context, tenant, job uuid.UUID, limit int, cursor string) ([]ObjectStatus, string, error) {
	limit = pageLimit(limit)
	after := -1
	if cursor != "" {
		n, err := strconv.Atoi(cursor)
		if err != nil {
			return nil, "", fmt.Errorf("engine: %w: cursor", ErrInvalid)
		}
		after = n
	}
	var out []ObjectStatus
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		if err := jobExists(ctx, tx, job); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `select object_no, key, phase, size, version, content_type, sha256, coalesce(digest, '')
			from veho.job_objects where job_id = $1 and object_no > $2 order by object_no limit $3`, job, after, limit+1)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ObjectStatus])
		return err
	})
	if err != nil {
		return nil, "", fmt.Errorf("engine: objects: %w", err)
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		next = strconv.Itoa(out[limit-1].No)
	}
	return out, next, nil
}

// Filter selects jobs for ListJobs (FR-16).
type Filter struct {
	State          string
	Since          time.Time
	SourceEndpoint string
	Labels         map[string]string
	// Limit is at most 500; 0 is 100.
	Limit int
	// Cursor is the NextCursor of the previous page.
	Cursor string
	// Reach, when not nil, keeps the jobs a caller reaches below the tenant
	// scope (veho-authentication.md §3.5).
	Reach *Reach
}

// Reach is what a caller below the tenant scope sees of the jobs: those
// created by Creator and, with Viewers, those of the policies on which one
// of Viewers holds view.
type Reach struct {
	Creator string
	Viewers []string
}

// JobAccess is how a caller reaches a job.
type JobAccess struct {
	// Own: the caller created it.
	Own bool
	// Viewed: one of the viewers holds view on its policy.
	Viewed bool
	// Policy is the name of its named policy, "" for an inline one.
	Policy string
}

// Access tells how creator and viewers reach a job; ErrNotFound when the
// tenant has no such job.
func (e *Engine) Access(ctx context.Context, tenant, job uuid.UUID, creator string, viewers []string) (JobAccess, error) {
	var a JobAccess
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select j.created_by = $2, coalesce(p.name, ''),
				p.name is not null and exists (select 1 from veho.policy_grants g
					where g.policy = p.name and g.grantee = any($3) and g.permission = 'view')
			from veho.jobs j left join veho.policies p on p.id = j.policy_ref where j.id = $1`, job, creator, viewers).
			Scan(&a.Own, &a.Policy, &a.Viewed)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrNotFound
	}
	if err != nil {
		return a, fmt.Errorf("engine: access: %w", err)
	}
	return a, nil
}

// ListJobs returns a page of the tenant's jobs, newest first, without their
// transfers, and the cursor of the next page ("" at the end).
func (e *Engine) ListJobs(ctx context.Context, tenant uuid.UUID, f Filter) ([]JobStatus, string, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, 500)
	q := "select " + jobColumns + " from veho.jobs j join veho.endpoints e on e.id = j.source_endpoint_id where true"
	var args []any
	arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	if f.State != "" {
		q += " and j.state = " + arg(f.State)
	}
	if !f.Since.IsZero() {
		q += " and j.created_at >= " + arg(f.Since)
	}
	if f.SourceEndpoint != "" {
		q += " and e.name = " + arg(f.SourceEndpoint)
	}
	if len(f.Labels) > 0 {
		l, _ := json.Marshal(f.Labels)
		q += " and j.labels @> " + arg(l) + "::jsonb"
	}
	if r := f.Reach; r != nil {
		q += " and (j.created_by = " + arg(r.Creator) + ` or exists (select 1 from veho.policies p join veho.policy_grants g on g.policy = p.name
			where p.id = j.policy_ref and g.permission = 'view' and g.grantee = any(` + arg(r.Viewers) + ")))"
	}
	if f.Cursor != "" {
		at, id, err := parseCursor(f.Cursor)
		if err != nil {
			return nil, "", fmt.Errorf("engine: %w: cursor", ErrInvalid)
		}
		q += " and (j.created_at, j.id) < (" + arg(at) + ", " + arg(id) + ")"
	}
	q += " order by j.created_at desc, j.id desc limit " + arg(limit+1)
	var out []JobStatus
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s JobStatus
			if err := scanJob(rows, &s); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, "", fmt.Errorf("engine: list: %w", err)
	}
	next := ""
	if len(out) > limit {
		out = out[:limit]
		last := out[limit-1]
		next = last.CreatedAt.UTC().Format(time.RFC3339Nano) + "_" + last.ID.String()
	}
	return out, next, nil
}

func parseCursor(c string) (time.Time, uuid.UUID, error) {
	at, id, ok := strings.Cut(c, "_")
	if !ok {
		return time.Time{}, uuid.UUID{}, errors.New("malformed")
	}
	t, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return time.Time{}, uuid.UUID{}, err
	}
	u, err := uuid.Parse(id)
	return t, u, err
}
