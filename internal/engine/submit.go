package engine

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"
	"uuid"

	"github.com/dbos-inc/dbos-transact-golang/dbos"
	"github.com/dihedron/veho/internal/audit"
	"github.com/dihedron/veho/internal/policy"
	"github.com/dihedron/veho/internal/store"
	"github.com/dihedron/veho/internal/topology"
	"github.com/dihedron/veho/pkg/plugin"
	"github.com/jackc/pgx/v5"
)

// Request is a job to accept (§3).
type Request struct {
	// CreatedBy is the caller's identity name (veho-authentication.md §3.1).
	CreatedBy string
	// IdempotencyKey makes a repeated submission by the same caller return
	// the first job (FR-2); empty, every submission is a new job.
	IdempotencyKey string
	// SourceEndpoint and SourcePath name the source object (INV-6).
	SourceEndpoint string
	SourcePath     string
	// SourceFormat is "" or "oci-layout" (veho-oci.md §4.3); SourceOptions
	// are an OCI source's (§3.1).
	SourceFormat  string
	SourceOptions SourceOptions
	// Policy is the policy document (veho-distribution-policy.md).
	Policy []byte
	// Labels are the client's own (veho-api-server.md §5).
	Labels map[string]string
	// PolicyRef names a stored policy instead of Policy (§5.1).
	PolicyRef *PolicyRef
}

// PolicyRef names a version of a named policy; Version 0 is the latest.
type PolicyRef struct {
	Name    string `json:"name"`
	Version int    `json:"version,omitempty"`
}

// JobInput is the input of ReplicateJob: IDs only (SEC-7, INV-5).
type JobInput struct {
	Tenant uuid.UUID `json:"tenant"`
	Job    uuid.UUID `json:"job"`
	// Run numbers the runs of the job: 0, then one per Retry (§4.6).
	Run int `json:"run,omitempty"`
}

// Quota defaults and the platform's ceiling (veho-distribution-policy.md §4).
const (
	defaultMaxDestinations  = 16
	platformMaxDestinations = 32
	defaultMaxActiveJobs    = 1000
	// the backoff's bounds (FR-12); a tenant's own bounds must keep the
	// policy defaults (2s, 15m) valid
	defaultMinRetryInitial  = time.Second
	defaultMaxRetryInterval = time.Hour
	policyRetryInitial      = 2 * time.Second
	policyRetryMaxInterval  = 15 * time.Minute
	// the sets of objects (veho-multi-object.md §4.5)
	defaultMaxObjects     = 10000
	platformMaxObjects    = 100000
	defaultMaxTransfers   = 50000
	platformMaxTransfers  = 500000
	defaultMaxObjectSize  = 10 << 30
	platformMaxObjectSize = 5 << 40
)

// Errors of Submit, for the API's status codes.
var (
	// ErrNotFound: the source endpoint, or the tenant, does not exist for
	// the caller (INV-4).
	ErrNotFound = errors.New("not found")
	// ErrQuota: the tenant has max_active_jobs jobs running (429).
	ErrQuota = errors.New("quota exceeded")
	// ErrSuspended: the tenant is suspended.
	ErrSuspended = errors.New("tenant suspended")
	// ErrIdempotencyReuse: the key was used for another request (409).
	ErrIdempotencyReuse = errors.New("idempotency key used for another request")
	// ErrInvalid: a request the engine refuses before the policy (400).
	ErrInvalid = errors.New("invalid request")
)

// Label limits (veho-api-server.md §5).
const (
	maxLabels     = 16
	maxLabelKey   = 63
	maxLabelValue = 255
)

// env is the policy environment of the tenant's quotas.
func (q Quotas) env(topo *topology.Topology, resolve func(string) (topology.Position, bool)) policy.Env {
	return policy.Env{Topology: topo, Resolve: resolve,
		MaxDestinations:  min(cmpOr(q.MaxDestinations, defaultMaxDestinations), platformMaxDestinations),
		MinRetryInitial:  cmp.Or(time.Duration(q.MinRetryInitial), defaultMinRetryInitial),
		MaxRetryInterval: cmp.Or(time.Duration(q.MaxRetryInterval), defaultMaxRetryInterval)}
}

// JobWorkflowID is the workflow ID of a job's first ReplicateJob.
func JobWorkflowID(job uuid.UUID) string { return "job/" + job.String() }

// Submit accepts a job: the job, its transfers and its workflow are committed
// together or not at all (INV-1). It returns the job and whether it is new.
// A policy the tenant may not submit fails with a *policy.Error.
func (e *Engine) Submit(ctx context.Context, tenant uuid.UUID, r Request) (uuid.UUID, bool, error) {
	var p policy.Policy
	if r.CreatedBy == "" {
		return uuid.UUID{}, false, fmt.Errorf("%w: a job has a creator", ErrInvalid)
	}
	if (r.PolicyRef == nil) == (len(r.Policy) == 0) {
		return uuid.UUID{}, false, fmt.Errorf("%w: give a policy or a policy reference", ErrInvalid)
	}
	if r.PolicyRef == nil {
		var err error
		if p, err = policy.Parse(r.Policy); err != nil {
			return uuid.UUID{}, false, &policy.Error{Code: policy.CodeInvalidPolicy, Message: err.Error()}
		}
	}
	if err := checkLabels(r.Labels); err != nil {
		return uuid.UUID{}, false, err
	}
	sum, err := requestHash(r, p)
	if err != nil {
		return uuid.UUID{}, false, err
	}
	var (
		job     uuid.UUID
		created bool
	)
	err = store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		var state string
		var q Quotas
		if err := tx.QueryRow(ctx, "select state, quotas from veho.tenants where id = veho.current_tenant()").Scan(&state, &q); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if state != "active" {
			return ErrSuspended
		}
		if r.IdempotencyKey != "" {
			if found, err := sameRequest(ctx, tx, r, sum, &job); found || err != nil {
				return err
			}
		}
		var ref *uuid.UUID
		if r.PolicyRef != nil {
			pv, err := loadPolicy(ctx, tx, r.PolicyRef.Name, r.PolicyRef.Version)
			if err != nil {
				return err
			}
			if p, err = policy.Parse(pv.Spec); err != nil {
				return &policy.Error{Code: policy.CodeInvalidPolicy, Message: err.Error()}
			}
			ref = &pv.ID
		}
		topo, err := LoadTopology(ctx, tx)
		if err != nil {
			return err
		}
		eps := endpoints{tx: tx, ctx: ctx, topo: topo}
		src, ok := eps.get(r.SourceEndpoint)
		if !ok {
			if eps.err != nil {
				return eps.err
			}
			return fmt.Errorf("source endpoint %q: %w", r.SourceEndpoint, ErrNotFound)
		}
		env := q.env(topo, func(name string) (topology.Position, bool) {
			ep, ok := eps.get(name)
			return ep.position, ok
		})
		env.Source = policy.Ref{Endpoint: r.SourceEndpoint, Path: r.SourcePath}
		if err := p.Validate(env); err != nil {
			if eps.err != nil {
				return eps.err
			}
			return err
		}
		if err := e.checkCapabilities(ctx, r.SourceEndpoint, r.SourcePath, src, p.Destinations, &eps); err != nil {
			return err
		}
		if err := e.checkSourceOptions(r, src); err != nil {
			return err
		}
		// shortcut: the count is not serialised with concurrent submissions,
		// so a burst can pass the quota by a few jobs; lock per tenant if
		// that ever matters
		var active int
		if err := tx.QueryRow(ctx, "select count(*) from veho.jobs where state in ('ACCEPTED', 'RUNNING')").Scan(&active); err != nil {
			return err
		}
		if active >= cmpOr(q.MaxActiveJobs, defaultMaxActiveJobs) {
			return ErrQuota
		}
		spec, err := json.Marshal(p)
		if err != nil {
			return err
		}
		job = uuid.NewV7()
		var key *string
		if r.IdempotencyKey != "" {
			key = &r.IdempotencyKey
		}
		labels, err := json.Marshal(cmpLabels(r.Labels))
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `insert into veho.jobs (id, tenant_id, idempotency_key, source_endpoint_id, source_path, policy, deadline_at, labels,
				request_sha256, policy_ref, created_by, source_format, source_options)
			values ($1, veho.current_tenant(), $2, $3, $4, $5, now() + $6 * interval '1 second', $7, $8, $9, $10, $11, $12)
			on conflict (tenant_id, created_by, idempotency_key) do nothing`,
			job, key, src.id, r.SourcePath, spec, time.Duration(p.Deadline).Seconds(), labels, sum, ref, r.CreatedBy, r.SourceFormat, r.SourceOptions)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 { // a concurrent submission of the same key won
			_, err := sameRequest(ctx, tx, r, sum, &job)
			return err
		}
		// the destinations; their transfers come with the objects, at resolve
		for i, d := range p.Destinations {
			ep, _ := eps.get(d.Endpoint)
			pos, err := json.Marshal(ep.position)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `insert into veho.job_destinations (tenant_id, job_id, dest_no, endpoint_id, path, position)
				values (veho.current_tenant(), $1, $2, $3, $4, $5)`, job, i, ep.id, d.Path, pos); err != nil {
				return err
			}
		}
		if e.beforeCommit != nil {
			if err := e.beforeCommit(); err != nil {
				return err
			}
		}
		if _, err := dbos.Enqueue[string](e.dbos, QueueJobs, WorkflowJob, JobInput{Tenant: tenant, Job: job},
			dbos.WithEnqueueWorkflowID(JobWorkflowID(job)),
			dbos.WithEnqueueQueuePartitionKey(tenant.String()),
			dbos.WithEnqueueTransaction(tx)); err != nil {
			return fmt.Errorf("enqueue: %w", err)
		}
		created = true
		return nil
	})
	if err != nil {
		if perr, ok := errors.AsType[*policy.Error](err); ok {
			return uuid.UUID{}, false, perr
		}
		if !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrQuota) && !errors.Is(err, ErrSuspended) && !errors.Is(err, ErrIdempotencyReuse) {
			slog.ErrorContext(ctx, "cannot accept the job", "tenant_id", tenant.String(), "error", err)
		}
		e.audit.Emit(ctx, audit.Event{Action: "JOB_SUBMIT", Outcome: audit.Failed, TenantID: tenant.String(), ResourceType: "job",
			Details: map[string]string{"error": err.Error()}})
		return uuid.UUID{}, false, fmt.Errorf("engine: submit: %w", err)
	}
	if created {
		e.audit.Emit(ctx, audit.Event{Action: "JOB_SUBMIT", Outcome: audit.Success, TenantID: tenant.String(), ResourceType: "job",
			ResourceID: job.String(), JobID: job.String(), WorkflowID: JobWorkflowID(job),
			Details: map[string]any{"source_endpoint": r.SourceEndpoint, "destinations": len(p.Destinations)}})
	}
	return job, created, nil
}

// checkCapabilities refuses a source whose driver cannot be a source that
// reads ranges, and a destination whose driver cannot be a sink, on this
// node (veho-sources.md §2, decision 1).
func (e *Engine) checkCapabilities(ctx context.Context, srcName, srcPath string, src endpoint, dests []policy.Destination, eps *endpoints) error {
	refuse := func(name, driver, why string) error {
		return &policy.Error{Code: policy.CodeInvalidEndpoint, Message: fmt.Sprintf("endpoint %q (driver %s): %s", name, driver, why)}
	}
	caps := func(name string, ep endpoint) (plugin.Capabilities, error) {
		d, ok := e.drivers[ep.driver]
		if !ok {
			return plugin.Capabilities{}, refuse(name, ep.driver, "no such driver on this node")
		}
		return d.Capabilities(), nil
	}
	c, err := caps(srcName, src)
	if err != nil {
		return err
	}
	if !c.Source || !c.RangeRead {
		return refuse(srcName, src.driver, "the driver cannot be a source (it must read ranges)")
	}
	// a set of objects: a prefix, or a source that only ever gives sets
	set := strings.HasSuffix(srcPath, "/") || c.Keys == plugin.KeysOCI
	for _, d := range dests {
		ep, _ := eps.get(d.Endpoint) // Validate found it
		c, err := caps(d.Endpoint, ep)
		if err != nil {
			return err
		}
		if !c.Sink {
			return refuse(d.Endpoint, ep.driver, "the driver cannot be a destination")
		}
		if !set {
			continue
		}
		keys, err := e.keysOf(ctx, ep.driver, ep.config)
		if err != nil {
			return err
		}
		if keys != plugin.KeysPaths && keys != plugin.KeysOCI {
			return fmt.Errorf("%w: the destination %q (driver %s) holds one object per path, not the set %q (veho-multi-object.md §2.2)",
				ErrInvalid, d.Endpoint, ep.driver, srcPath)
		}
	}
	return nil
}

// SourceOptions are an OCI source's options (veho-oci.md §3.1).
type SourceOptions struct {
	Platforms []string `json:"platforms,omitempty"`
	Referrers string   `json:"referrers,omitempty"` // all ("") or none
	RefName   string   `json:"ref_name,omitempty"`  // a layout's manifest
}

func (o SourceOptions) set() bool {
	return len(o.Platforms) > 0 || o.Referrers != "" || o.RefName != ""
}

func (o SourceOptions) orNil() *SourceOptions {
	if !o.set() {
		return nil
	}
	return &o
}

// platformRE is os/arch[/variant], as an OCI index's platforms.
var platformRE = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9_]+(/[a-z0-9]+)?$`)

// checkSourceOptions refuses a format or options the source cannot take
// (veho-oci.md §3.1, §6.2).
func (e *Engine) checkSourceOptions(r Request, src endpoint) error {
	o := r.SourceOptions
	switch r.SourceFormat {
	case "":
		if o.set() && e.drivers[src.driver].Capabilities().Keys != plugin.KeysOCI {
			return fmt.Errorf("%w: the source options are for OCI sources only (an oci endpoint, or format oci-layout)", ErrInvalid)
		}
		if o.RefName != "" {
			return fmt.Errorf("%w: ref_name is for format oci-layout only", ErrInvalid)
		}
	case "oci-layout":
		if e.drivers[src.driver].Capabilities().Keys != plugin.KeysPaths {
			return fmt.Errorf("%w: format oci-layout needs a source whose keys are paths (file, s3, swift, sftp, ftp, nexus)", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: format %q: want oci-layout or none", ErrInvalid, r.SourceFormat)
	}
	if len(o.Platforms) > 32 {
		return fmt.Errorf("%w: at most 32 platforms", ErrInvalid)
	}
	for _, p := range o.Platforms {
		if !platformRE.MatchString(p) {
			return fmt.Errorf("%w: platform %q: want os/arch[/variant]", ErrInvalid, p)
		}
	}
	if o.Referrers != "" && o.Referrers != "all" && o.Referrers != "none" {
		return fmt.Errorf("%w: referrers %q: want all or none", ErrInvalid, o.Referrers)
	}
	return nil
}

func cmpOr(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

// endpoint is an endpoint of the tenant, with its position and driver.
type endpoint struct {
	id       uuid.UUID
	driver   string
	config   []byte
	position topology.Position
}

// endpoints resolves the tenant's endpoints by name, once each; a database
// error is kept in err and reported by the caller.
type endpoints struct {
	ctx   context.Context
	tx    pgx.Tx
	topo  *topology.Topology
	cache map[string]*endpoint
	err   error
}

func (s *endpoints) get(name string) (endpoint, bool) {
	if s.cache == nil {
		s.cache = map[string]*endpoint{}
	}
	if ep, ok := s.cache[name]; ok {
		return derefOr(ep), ep != nil
	}
	var (
		id          uuid.UUID
		loc, driver string
		cfg         []byte
	)
	err := s.tx.QueryRow(s.ctx, "select id, location_id, driver, config from veho.endpoints where name = $1", name).Scan(&id, &loc, &driver, &cfg)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) && s.err == nil {
			s.err = err
		}
		s.cache[name] = nil
		return endpoint{}, false
	}
	pos, err := s.topo.Position(loc)
	if err != nil {
		s.err = err
		s.cache[name] = nil
		return endpoint{}, false
	}
	s.cache[name] = &endpoint{id: id, driver: driver, config: cfg, position: pos}
	return *s.cache[name], true
}

func derefOr(ep *endpoint) endpoint {
	if ep == nil {
		return endpoint{}
	}
	return *ep
}

// sameRequest finds the job of an idempotency key: found, it sets *job, or
// fails with ErrIdempotencyReuse when the key served another request.
func sameRequest(ctx context.Context, tx pgx.Tx, r Request, sum []byte, job *uuid.UUID) (bool, error) {
	var prev []byte
	err := tx.QueryRow(ctx, "select id, request_sha256 from veho.jobs where created_by = $1 and idempotency_key = $2", r.CreatedBy, r.IdempotencyKey).Scan(job, &prev)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return false, nil
	case err != nil:
		return false, err
	case !bytes.Equal(prev, sum):
		return true, ErrIdempotencyReuse
	}
	return true, nil
}

// requestHash is the SHA-256 of the request's canonical form: the source,
// the normalised inline policy or the policy reference, and the labels, encoded by encoding/json, which
// sorts map keys.
func requestHash(r Request, p policy.Policy) ([]byte, error) {
	b, err := json.Marshal(struct {
		Endpoint, Path string
		Policy         policy.Policy
		Ref            *PolicyRef
		Labels         map[string]string
		Format         string         `json:",omitempty"`
		Options        *SourceOptions `json:",omitempty"`
	}{r.SourceEndpoint, r.SourcePath, p, r.PolicyRef, cmpLabels(r.Labels), r.SourceFormat, r.SourceOptions.orNil()})
	if err != nil {
		return nil, err
	}
	s := sha256.Sum256(b)
	return s[:], nil
}

func cmpLabels(l map[string]string) map[string]string {
	if l == nil {
		return map[string]string{}
	}
	return l
}

func checkLabels(l map[string]string) error {
	if len(l) > maxLabels {
		return fmt.Errorf("%w: at most %d labels", ErrInvalid, maxLabels)
	}
	for k, v := range l {
		if k == "" || len(k) > maxLabelKey || len(v) > maxLabelValue {
			return fmt.Errorf("%w: label %q: keys of 1 to %d characters, values of at most %d", ErrInvalid, k, maxLabelKey, maxLabelValue)
		}
	}
	return nil
}
