package ui

import (
	"net/http"
	"net/url"
	"strings"
	"time"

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
		if p := checkProblem(checks.GetChecks()); p != "" {
			d.Unreachable = append(d.Unreachable, endpointProblem{Name: e.GetName(), Problem: p})
		}
	}
	p := s.frame(r, "Dashboard", "/ui/")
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
	p := s.frame(r, "Jobs", "/ui/jobs")
	p.Content = jp
	s.page(w, r, http.StatusOK, "jobs", p)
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
	Job  *vehov1.Job
	ETag string
	Poll bool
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
	p := s.frame(r, "Job "+id, "/ui/jobs")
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
	s.fragment(w, r, http.StatusOK, "job-live", l)
}
