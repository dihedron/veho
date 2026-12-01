package api

import (
	"context"
	"encoding/json"
	"strings"
	"time"
	"uuid"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/internal/authz"
	"github.com/dihedron/veho/internal/engine"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// tenant is the caller's tenant; a platform administrator has none and
// cannot act on jobs.
func tenant(ctx context.Context) (uuid.UUID, error) {
	p := principal(ctx)
	if p.Tenant == nil {
		return uuid.UUID{}, fail(pPermission, "jobs belong to tenants")
	}
	return *p.Tenant, nil
}

// jobID parses a job ID; a malformed one is as missing as another tenant's.
func jobID(s string) (uuid.UUID, error) {
	id, err := uuid.Parse(s)
	if err != nil {
		return uuid.UUID{}, engine.ErrNotFound
	}
	return id, nil
}

// accepted makes the REST answer 202 with the job's Location.
func accepted(ctx context.Context, id string) {
	_ = grpc.SetHeader(ctx, metadata.Pairs("x-http-code", "202", "location", "/v1/jobs/"+id))
}

// CreateJob implements JobService.
func (s *Server) CreateJob(ctx context.Context, r *vehov1.CreateJobRequest) (*vehov1.Job, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	if r.GetSource().GetEndpoint() == "" || r.GetSource().GetPath() == "" || (r.GetPolicy() == nil) == (r.GetPolicyRef() == nil) {
		return nil, fail(pInvalid, "source.endpoint, source.path and one of policy and policy_ref are required")
	}
	var (
		pol []byte
		ref *engine.PolicyRef
	)
	if pr := r.GetPolicyRef(); pr != nil {
		// submitting under a policy needs submit on it (SEC-21)
		if err := s.pol.need(ctx, pr.GetName(), "job.submit"); err != nil {
			return nil, err
		}
		ref = &engine.PolicyRef{Name: pr.GetName(), Version: int(pr.GetVersion())}
	} else {
		if err := s.pol.mayInline(ctx); err != nil {
			return nil, err
		}
		var err error
		if pol, err = protojson.Marshal(r.GetPolicy()); err != nil {
			return nil, fail(pInvalid, "policy: "+err.Error())
		}
	}
	key := r.GetIdempotencyKey()
	if key == "" {
		key = first(ctx, "idempotency-key")
	}
	id, _, err := s.engine.Submit(ctx, t, engine.Request{CreatedBy: principal(ctx).Name, IdempotencyKey: key, SourceEndpoint: r.GetSource().GetEndpoint(),
		SourcePath: r.GetSource().GetPath(), Policy: pol, PolicyRef: ref, Labels: r.GetLabels(), SourceFormat: r.GetSource().GetFormat(),
		SourceOptions: engine.SourceOptions{Platforms: r.GetSource().GetOci().GetPlatforms(), Referrers: r.GetSource().GetOci().GetReferrers(),
			RefName: r.GetSource().GetOci().GetRefName()}})
	if err != nil {
		return nil, err
	}
	accepted(ctx, id.String())
	return s.job(ctx, t, id)
}

func (s *Server) job(ctx context.Context, t, id uuid.UUID) (*vehov1.Job, error) {
	st, err := s.engine.Status(ctx, t, id)
	if err != nil {
		return nil, err
	}
	return toJob(st), nil
}

// etag is the hash of a job's view.
func etag(j *vehov1.Job) string { return vehov1.ETag(j) }

// reach fails unless the caller holds perm on the job at its scope
// (veho-authentication.md §3.5): NotFound when it cannot even read it
// (INV-4), PermissionDenied when it can. It returns the job's access, empty
// at the tenant scope.
func (s *Server) reach(ctx context.Context, t, id uuid.UUID, perm string) (engine.JobAccess, error) {
	p := principal(ctx)
	sc := p.scope(perm)
	if sc == authz.Tenant {
		return engine.JobAccess{}, nil
	}
	a, err := s.engine.Access(ctx, t, id, p.Name, p.grantees())
	if err != nil {
		return a, err
	}
	reaches := func(sc authz.Scope) bool {
		return sc == authz.Tenant || a.Own && sc >= authz.Own || a.Viewed && sc >= authz.Granted
	}
	switch {
	case reaches(sc):
		return a, nil
	case reaches(p.scope("job.read")):
		return a, fail(pPermission, "not allowed on this job")
	}
	return a, engine.ErrNotFound
}

// GetJob implements JobService, with the REST long poll (§5).
func (s *Server) GetJob(ctx context.Context, r *vehov1.GetJobRequest) (*vehov1.Job, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	id, err := jobID(r.GetId())
	if err != nil {
		return nil, err
	}
	if _, err := s.reach(ctx, t, id, "job.read"); err != nil {
		return nil, err
	}
	wait := min(time.Duration(r.GetWait())*time.Second, maxWait)
	until := time.Now().Add(wait)
	known := first(ctx, "if-none-match")
	for {
		j, err := s.job(ctx, t, id)
		if err != nil {
			return nil, err
		}
		tag := etag(j)
		if known != tag || wait <= 0 {
			_ = grpc.SetHeader(ctx, metadata.Pairs("etag", tag))
			return j, nil
		}
		if time.Now().After(until) {
			_ = grpc.SetHeader(ctx, metadata.Pairs("etag", tag))
			return nil, fail(pNotModified, "not modified")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(watchInterval):
		}
	}
}

// ListTransfers implements JobService.
func (s *Server) ListTransfers(ctx context.Context, r *vehov1.ListTransfersRequest) (*vehov1.ListTransfersResponse, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	id, err := jobID(r.GetId())
	if err != nil {
		return nil, err
	}
	if _, err := s.reach(ctx, t, id, "job.read"); err != nil {
		return nil, err
	}
	f := engine.TransferFilter{Destination: r.GetDestination(), State: r.GetState(), Limit: int(r.GetLimit()), Cursor: r.GetCursor()}
	if r.Written != nil {
		w := r.GetWritten()
		f.Written = &w
	}
	trs, next, err := s.engine.ListTransfers(ctx, t, id, f)
	if err != nil {
		return nil, err
	}
	out := &vehov1.ListTransfersResponse{NextCursor: next}
	for _, tr := range trs {
		out.Transfers = append(out.Transfers, toTransfer(tr))
	}
	return out, nil
}

// ListObjects implements JobService.
func (s *Server) ListObjects(ctx context.Context, r *vehov1.ListObjectsRequest) (*vehov1.ListObjectsResponse, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	id, err := jobID(r.GetId())
	if err != nil {
		return nil, err
	}
	if _, err := s.reach(ctx, t, id, "job.read"); err != nil {
		return nil, err
	}
	objs, next, err := s.engine.ListObjects(ctx, t, id, int(r.GetLimit()), r.GetCursor())
	if err != nil {
		return nil, err
	}
	out := &vehov1.ListObjectsResponse{NextCursor: next}
	for _, o := range objs {
		out.Objects = append(out.Objects, &vehov1.Object{Key: o.Key, Phase: int32(o.Phase), Size: o.Size, Version: o.Version, //nolint:gosec // small
			ContentType: o.ContentType, Sha256: o.SHA256, Digest: o.Digest})
	}
	return out, nil
}

// ListJobs implements JobService.
func (s *Server) ListJobs(ctx context.Context, r *vehov1.ListJobsRequest) (*vehov1.ListJobsResponse, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	f := engine.Filter{State: r.GetState(), SourceEndpoint: r.GetSourceEndpoint(), Labels: r.GetLabel(), Limit: int(r.GetLimit()), Cursor: r.GetCursor()}
	if r.GetSince() != nil {
		f.Since = r.GetSince().AsTime()
	}
	p := principal(ctx)
	switch p.scope("job.list") {
	case authz.Own:
		f.Reach = &engine.Reach{Creator: p.Name}
	case authz.Granted:
		f.Reach = &engine.Reach{Creator: p.Name, Viewers: p.grantees()}
	}
	jobs, next, err := s.engine.ListJobs(ctx, t, f)
	if err != nil {
		return nil, err
	}
	out := &vehov1.ListJobsResponse{NextCursor: next}
	for _, j := range jobs {
		out.Jobs = append(out.Jobs, toJob(j))
	}
	return out, nil
}

// CancelJob implements JobService.
func (s *Server) CancelJob(ctx context.Context, r *vehov1.JobRef) (*vehov1.Job, error) {
	return s.control(ctx, r, "job.cancel", s.engine.Cancel)
}

// RetryJob implements JobService: below the tenant scope, the caller must
// still be allowed to submit under the job's policy (SEC-21).
func (s *Server) RetryJob(ctx context.Context, r *vehov1.JobRef) (*vehov1.Job, error) {
	return s.control(ctx, r, "job.retry", s.engine.Retry)
}

func (s *Server) control(ctx context.Context, r *vehov1.JobRef, perm string, fn func(context.Context, uuid.UUID, uuid.UUID) error) (*vehov1.Job, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	id, err := jobID(r.GetId())
	if err != nil {
		return nil, err
	}
	a, err := s.reach(ctx, t, id, perm)
	if err != nil {
		return nil, err
	}
	if perm == "job.retry" && principal(ctx).scope(perm) != authz.Tenant {
		if a.Policy == "" {
			err = s.pol.mayInline(ctx)
		} else {
			err = s.pol.need(ctx, a.Policy, "job.submit")
		}
		if err != nil {
			return nil, err
		}
	}
	if err := fn(ctx, t, id); err != nil {
		return nil, err
	}
	accepted(ctx, id.String())
	return s.job(ctx, t, id)
}

// WatchJob implements JobService: the job each time it changes, until it
// settles; the caller is re-authorised every minute (API-11).
func (s *Server) WatchJob(r *vehov1.JobRef, ss grpc.ServerStreamingServer[vehov1.Job]) error {
	ctx := ss.Context()
	if s.watches.Add(1) > s.max {
		s.watches.Add(-1)
		return fail(pWatches, "too many watches on this node")
	}
	defer s.watches.Add(-1)
	t, err := tenant(ctx)
	if err != nil {
		return err
	}
	id, err := jobID(r.GetId())
	if err != nil {
		return err
	}
	if _, err := s.reach(ctx, t, id, "job.read"); err != nil {
		return err
	}
	sent, checked := "", time.Now()
	for {
		if time.Since(checked) > s.reauth {
			if err := s.stillAllowed(ctx, t, id); err != nil {
				return err
			}
			checked = time.Now()
		}
		j, err := s.job(ctx, t, id)
		if err != nil {
			return err
		}
		if tag := etag(j); tag != sent {
			if err := ss.Send(j); err != nil {
				return err
			}
			sent = tag
		}
		if j.GetSettledAt() != nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(watchInterval):
		}
	}
}

func ts(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(*t)
}

// toProblem turns a last_error ({class, message}) into a Problem.
func toProblem(raw json.RawMessage) *vehov1.Problem {
	var e struct{ Class, Message string }
	if len(raw) == 0 || json.Unmarshal(raw, &e) != nil || (e.Class == "" && e.Message == "") {
		return nil
	}
	return &vehov1.Problem{Code: strings.ToLower(e.Class), Message: e.Message}
}

func toTransfer(t engine.TransferStatus) *vehov1.Transfer {
	tr := &vehov1.Transfer{Id: t.ID.String(), Endpoint: t.Endpoint, Path: t.Path, Position: t.Position, State: t.State,
		BytesDone: t.BytesDone, Attempt: int32(t.Attempt), LastError: toProblem(t.LastError), FinishedAt: ts(t.FinishedAt), //nolint:gosec // small counts
		Destination: int32(t.Destination), Object: t.Object, Skipped: t.Skipped} //nolint:gosec // small counts
	if t.BytesTotal != nil {
		tr.BytesTotal = *t.BytesTotal
	}
	return tr
}

func toJob(s engine.JobStatus) *vehov1.Job {
	j := &vehov1.Job{
		Id: s.ID.String(), State: s.State, Labels: s.Labels,
		Source:    &vehov1.Source{Endpoint: s.SourceEndpoint, Path: s.SourcePath, Version: s.SourceVersion},
		CreatedAt: timestamppb.New(s.CreatedAt), UpdatedAt: timestamppb.New(s.UpdatedAt), DeadlineAt: timestamppb.New(s.DeadlineAt),
		SatisfiedAt: ts(s.SatisfiedAt), CompletedAt: ts(s.CompletedAt), SettledAt: ts(s.SettledAt),
		Copies:    &vehov1.Copies{Done: int32(s.Copies), Total: int32(s.Destinations)}, //nolint:gosec // small counts
		LastError: toProblem(s.LastError),
	}
	if s.SourceSize != nil {
		j.Source.Size = *s.SourceSize
	}
	if s.PolicyName != nil && s.PolicyVersion != nil {
		j.PolicyRef = &vehov1.PolicyRef{Name: *s.PolicyName, Version: int32(*s.PolicyVersion)} //nolint:gosec // small
	}
	j.Source.Pinned, j.Source.Objects = s.SourcePinned, int32(s.Objects) //nolint:gosec // capped by the quota
	j.Source.Format = s.SourceFormat
	if o := s.SourceOptions; len(o.Platforms) > 0 || o.Referrers != "" || o.RefName != "" {
		j.Source.Oci = &vehov1.OCIOptions{Platforms: o.Platforms, Referrers: o.Referrers, RefName: o.RefName}
	}
	for _, d := range s.Dests {
		j.Destinations = append(j.Destinations, &vehov1.Destination{Endpoint: d.Endpoint, Path: d.Path, Position: d.Position, State: d.State,
			Phase: int32(d.Phase), BytesDone: d.BytesDone, BytesTotal: d.BytesTotal, LastError: toProblem(d.LastError), //nolint:gosec // small counts
			Objects: &vehov1.Objects{Done: int32(d.Succeeded), Failed: int32(d.Failed), Total: int32(d.Total)}}) //nolint:gosec // small counts
	}
	// from the job's own sums, so that a list, which reads no destinations,
	// says the same as the job's page
	if s.BytesTotal > 0 {
		j.Progress = float64(s.BytesDone) / float64(s.BytesTotal)
	}
	return j
}
