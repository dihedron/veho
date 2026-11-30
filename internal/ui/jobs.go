package ui

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"uuid"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// jobStates are a job's states, for the filters.
var jobStates = []string{"ACCEPTED", "RUNNING", "SUCCEEDED", "FAILED", "CANCELLED"}

// countLimit is the most jobs the dashboard counts in one state; past it
// the count shows as more.
const countLimit = 500

// count is how many jobs, at least N when More.
type count struct {
	N    int
	More bool
}

// endpointProblem is an endpoint whose last network check failed.
type endpointProblem struct {
	Name, Problem string
}

// dashboard is the dashboard's content.
type dashboard struct {
	Running, Accepted, Failed count
	Failures                  []*vehov1.Job // the last ones, newest first
	Unreachable               []endpointProblem
	Checks                    bool // the person may see the endpoints' checks
}

// home is GET /ui/: the dashboard (veho-webui.md §2): the jobs running,
// accepted and failed in the last 24 hours, the last failures, and the
// endpoints whose last network check failed.
func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	sess := current(r)
	if sess.tenant == "" {
		http.Redirect(w, r, "/ui/tenant", http.StatusSeeOther)
		return
	}
	ctx := call(r, sess)
	jobs := vehov1.NewJobServiceClient(s.conn)
	var d dashboard
	since := timestamppb.New(time.Now().Add(-24 * time.Hour))
	for _, c := range []struct {
		state string
		since *timestamppb.Timestamp
		to    *count
	}{{"RUNNING", nil, &d.Running}, {"ACCEPTED", nil, &d.Accepted}, {"FAILED", since, &d.Failed}} {
		list, err := jobs.ListJobs(ctx, &vehov1.ListJobsRequest{State: c.state, Since: c.since, Limit: countLimit})
		if err != nil {
			s.apiError(w, r, err)
			return
		}
		*c.to = count{N: len(list.GetJobs()), More: list.GetNextCursor() != ""}
		if c.state == "FAILED" {
			d.Failures = list.GetJobs()[:min(5, len(list.GetJobs()))]
		}
	}
	p := s.frame(r, "Dashboard", "/ui/")
	if d.Checks = p.Role == "admin"; d.Checks { // the checks are an admin's (NC-5)
		endpoints := vehov1.NewEndpointServiceClient(s.conn)
		list, err := endpoints.ListEndpoints(ctx, &vehov1.ListEndpointsRequest{})
		if err != nil {
			s.apiError(w, r, err)
			return
		}
		// shortcut: one call per endpoint; a tenant with hundreds of endpoints
		// wants the last check's outcome in ListEndpoints
		for _, e := range list.GetEndpoints() {
			checks, err := endpoints.ListEndpointChecks(ctx, &vehov1.EndpointName{Name: e.GetName()})
			if err != nil {
				s.apiError(w, r, err)
				return
			}
			if why := checkProblem(checks.GetChecks()); why != "" {
				d.Unreachable = append(d.Unreachable, endpointProblem{Name: e.GetName(), Problem: why})
			}
		}
	}
	p.Content = d
	s.page(w, r, http.StatusOK, "dashboard", p)
}

// checkProblem is why the newest complete check of checks failed, or "".
func checkProblem(checks []*vehov1.EndpointCheck) string {
	for _, c := range checks { // newest first
		if c.GetState() != "complete" {
			continue
		}
		if c.GetError() != "" {
			return c.GetError()
		}
		for _, n := range c.GetNodes() {
			if !n.GetAnswered() {
				return "node " + n.GetNode() + " did not answer"
			}
			for _, f := range n.GetResults() {
				if f.GetStatus() == "unreachable" {
					return f.GetHost() + " unreachable from " + n.GetNode() + ": " + f.GetReason()
				}
			}
		}
		return ""
	}
	return ""
}

// jobFilter is the jobs page's filter, as its query.
type jobFilter struct {
	State, Source, Label, Since string
}

// sinces are the choices of the filter's since.
var sinces = map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}

type jobsPage struct {
	Submit bool // the person may submit a job
	Jobs   []*vehov1.Job
	Filter jobFilter
	Next   string // the next page's URL, or ""
	States []string
}

// jobs is GET /ui/jobs: the tenant's jobs, newest first, filtered.
func (s *Server) jobs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := jobFilter{State: q.Get("state"), Source: q.Get("source"), Label: q.Get("label"), Since: q.Get("since")}
	req := &vehov1.ListJobsRequest{State: f.State, SourceEndpoint: f.Source, Cursor: q.Get("cursor"), Limit: 50}
	if d, ok := sinces[f.Since]; ok {
		req.Since = timestamppb.New(time.Now().Add(-d))
	}
	if f.Label != "" {
		k, v, ok := strings.Cut(f.Label, "=")
		if !ok {
			s.message(w, r, http.StatusUnprocessableEntity, "Jobs", "A label filter is key=value.")
			return
		}
		req.Label = map[string]string{strings.TrimSpace(k): strings.TrimSpace(v)}
	}
	list, err := vehov1.NewJobServiceClient(s.conn).ListJobs(call(r, current(r)), req)
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	jp := jobsPage{Jobs: list.GetJobs(), Filter: f, States: jobStates}
	if c := list.GetNextCursor(); c != "" {
		jp.Next = "/ui/jobs?" + with(q, "cursor", c)
	}
	if partial(r) {
		s.fragment(w, r, http.StatusOK, "jobs-table", jp)
		return
	}
	p := s.frame(r, "Jobs", "/ui/jobs")
	jp.Submit = operates(p.Role)
	p.Content = jp
	s.page(w, r, http.StatusOK, "jobs", p)
}

// partial: an htmx request for a part of a page, which gets that part
// alone: htmx may not process a whole page's scripts under the CSP's
// Trusted Types, and the part is all it swaps. A history restore gets the
// page.
func partial(r *http.Request) bool {
	return r.Header.Get("HX-Request") != "" && r.Header.Get("HX-History-Restore-Request") == ""
}

// with is q's encoding with key set to value.
func with(q url.Values, key, value string) string {
	c := url.Values{}
	for k, v := range q {
		c[k] = v
	}
	c.Set(key, value)
	return c.Encode()
}

// liveJob is a job's live part: its state and destinations, polled while
// it is not settled (veho-webui.md §3).
type liveJob struct {
	Job     *vehov1.Job
	ETag    string
	Poll    bool
	Operate bool // the person may cancel and retry
}

func live(j *vehov1.Job) liveJob {
	return liveJob{Job: j, ETag: vehov1.ETag(j), Poll: j.GetSettledAt() == nil}
}

// transferFilter is the job page's filter of its transfers.
type transferFilter struct {
	Destination, State, Written string
}

type jobPage struct {
	Live                       liveJob
	Filter                     transferFilter
	Transfers                  []*vehov1.Transfer
	Objects                    []*vehov1.Object
	NextTransfers, NextObjects string
}

// job is GET /ui/jobs/{id}: the job, its transfers and its objects, each
// paged on its own.
func (s *Server) job(w http.ResponseWriter, r *http.Request) {
	ctx, id, q := call(r, current(r)), r.PathValue("id"), r.URL.Query()
	part := q.Get("part")
	q.Del("part") // the links of the page are the page's
	jobs := vehov1.NewJobServiceClient(s.conn)
	j, err := jobs.GetJob(ctx, &vehov1.GetJobRequest{Id: id})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	jp := jobPage{Live: live(j), Filter: transferFilter{Destination: q.Get("destination"), State: q.Get("state"), Written: q.Get("written")}}
	tr := &vehov1.ListTransfersRequest{Id: id, Destination: jp.Filter.Destination, State: jp.Filter.State, Cursor: q.Get("transfers"), Limit: 50}
	switch jp.Filter.Written {
	case "yes":
		tr.Written = new(true)
	case "no":
		tr.Written = new(false)
	}
	ts, err := jobs.ListTransfers(ctx, tr)
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	jp.Transfers = ts.GetTransfers()
	if c := ts.GetNextCursor(); c != "" {
		jp.NextTransfers = "/ui/jobs/" + url.PathEscape(id) + "?" + with(q, "transfers", c)
	}
	if j.GetSource().GetObjects() > 1 {
		os, err := jobs.ListObjects(ctx, &vehov1.ListObjectsRequest{Id: id, Cursor: q.Get("objects"), Limit: 50})
		if err != nil {
			s.apiError(w, r, err)
			return
		}
		jp.Objects = os.GetObjects()
		if c := os.GetNextCursor(); c != "" {
			jp.NextObjects = "/ui/jobs/" + url.PathEscape(id) + "?" + with(q, "objects", c)
		}
	}
	if partial(r) && (part == "transfers" || part == "objects") {
		s.fragment(w, r, http.StatusOK, part+"-table", jp)
		return
	}
	p := s.frame(r, "Job "+id, "/ui/jobs")
	jp.Live.Operate = operates(p.Role)
	p.Content = jp
	s.page(w, r, http.StatusOK, "job", p)
}

// jobLive is GET /ui/jobs/{id}/live: the job's live part, or 304 when its
// ETag is the browser's If-None-Match (veho-webui.md §3).
func (s *Server) jobLive(w http.ResponseWriter, r *http.Request) {
	j, err := vehov1.NewJobServiceClient(s.conn).GetJob(call(r, current(r)), &vehov1.GetJobRequest{Id: r.PathValue("id")})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	l := live(j)
	w.Header().Set("ETag", l.ETag)
	if r.Header.Get("If-None-Match") == l.ETag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	role, _ := s.role(r)
	l.Operate = operates(role)
	s.fragment(w, r, http.StatusOK, "job-live", l)
}

// jobAction is POST /ui/jobs/{id}/cancel and /retry: the job's page again,
// or the API's refusal in place.
func (s *Server) jobAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	jobs, ctx := vehov1.NewJobServiceClient(s.conn), call(r, current(r))
	var err error
	if strings.HasSuffix(r.URL.Path, "/cancel") {
		_, err = jobs.CancelJob(ctx, &vehov1.JobRef{Id: id})
	} else {
		_, err = jobs.RetryJob(ctx, &vehov1.JobRef{Id: id})
	}
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, "/ui/jobs/"+url.PathEscape(id))
}

// submitPage is the submission form's content.
type submitPage struct {
	Editor    editor // the inline policy's
	Endpoints []*vehov1.Endpoint
	Policies  []*vehov1.Policy
	Form      url.Values // the values to show again
	Key       string     // the idempotency key of this form
}

// submitPage is GET /ui/jobs/new: the submission form, with a fresh
// idempotency key, so that a form sent twice makes one job.
func (s *Server) submitPage(w http.ResponseWriter, r *http.Request) {
	ctx := call(r, current(r))
	eps, err := vehov1.NewEndpointServiceClient(s.conn).ListEndpoints(ctx, &vehov1.ListEndpointsRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	pols, err := vehov1.NewPolicyServiceClient(s.conn).ListPolicies(ctx, &vehov1.ListPoliciesRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	e, doc := edit(url.Values{"tab": {"json"}, "show": {"form"}, "document": {`{"destinations": []}`}})
	if err := s.fill(ctx, &e, doc); err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Submit a job", "/ui/jobs")
	p.Content = submitPage{Editor: e, Endpoints: eps.GetEndpoints(), Policies: pols.GetPolicies(), Form: url.Values{"policy_kind": {"named"}}, Key: uuid.NewV7().String()}
	s.page(w, r, http.StatusOK, "submit", p)
}

// submit is POST /ui/jobs: an inline policy validated first, then the job;
// the job's page, or the refusal in the form.
func (s *Server) submit(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.message(w, r, http.StatusUnprocessableEntity, "Submit", "The form cannot be read.")
		return
	}
	req, err := submitRequest(r.PostForm)
	if err != nil {
		s.message(w, r, http.StatusUnprocessableEntity, "Submit", err.Error())
		return
	}
	ctx := call(r, current(r))
	if req.GetPolicy() != nil {
		v, err := vehov1.NewPolicyServiceClient(s.conn).ValidatePolicy(ctx, &vehov1.ValidatePolicyRequest{Policy: req.GetPolicy()})
		if err != nil {
			s.apiError(w, r, err)
			return
		}
		if !v.GetValid() {
			s.message(w, r, http.StatusUnprocessableEntity, "Submit", "The policy is not valid: "+v.GetMessage())
			return
		}
	}
	j, err := vehov1.NewJobServiceClient(s.conn).CreateJob(ctx, req)
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, "/ui/jobs/"+url.PathEscape(j.GetId()))
}

// refusal is an error written for the person: a sentence.
type refusal string

func (r refusal) Error() string { return string(r) }

// submitRequest is the job the submission form f asks for; its error is
// for the person.
func submitRequest(f url.Values) (*vehov1.CreateJobRequest, error) {
	get := func(k string) string { return strings.TrimSpace(f.Get(k)) }
	req := &vehov1.CreateJobRequest{IdempotencyKey: get("idempotency_key"), Source: &vehov1.ObjectRef{Endpoint: get("endpoint"), Path: get("path")}}
	if req.Source.Endpoint == "" || req.Source.Path == "" {
		return nil, refusal("Choose the source's endpoint and give its path.")
	}
	switch req.Source.Format = get("format"); req.Source.Format {
	case "", "oci-layout":
	default:
		return nil, refusal("The source's format is the driver's or oci-layout.")
	}
	oci := &vehov1.OCIOptions{Referrers: get("referrers"), RefName: get("ref_name")}
	if oci.Referrers != "" && oci.Referrers != "all" && oci.Referrers != "none" {
		return nil, refusal("The referrers are all or none.")
	}
	oci.Platforms = strings.FieldsFunc(get("platforms"), func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\r' || c == '\t' })
	if len(oci.Platforms) > 0 || oci.Referrers != "" || oci.RefName != "" {
		req.Source.Oci = oci
	}
	for line := range strings.Lines(f.Get("labels")) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if k = strings.TrimSpace(k); !ok || k == "" {
			return nil, refusal("Each label is a line key=value.")
		}
		if req.Labels == nil {
			req.Labels = map[string]string{}
		}
		req.Labels[k] = strings.TrimSpace(v)
	}
	switch get("policy_kind") {
	case "named":
		ref := &vehov1.PolicyRef{Name: get("policy")}
		if ref.Name == "" {
			return nil, refusal("Choose a policy.")
		}
		if v := get("version"); v != "" {
			n, err := strconv.ParseInt(v, 10, 32)
			if err != nil || n < 0 {
				return nil, refusal("A policy's version is a number; empty is the latest.")
			}
			ref.Version = int32(n)
		}
		req.PolicyRef = ref
	case "inline":
		st, err := editedPolicy(f)
		if err != nil {
			return nil, err
		}
		req.Policy = st
	default:
		return nil, refusal("Choose a named policy or write one.")
	}
	return req, nil
}
