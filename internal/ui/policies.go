package ui

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

// toStruct is the document as the API takes it.
func toStruct(doc map[string]any) (*structpb.Struct, error) {
	st := &structpb.Struct{}
	return st, protojson.Unmarshal([]byte(canonical(doc)), st)
}

// fill gives the editor the tenant's endpoints and the API's validation
// of the document.
func (s *Server) fill(ctx context.Context, e *editor, doc map[string]any) error {
	eps, err := vehov1.NewEndpointServiceClient(s.conn).ListEndpoints(ctx, &vehov1.ListEndpointsRequest{})
	if err != nil {
		return err
	}
	for _, ep := range eps.GetEndpoints() {
		e.Endpoints = append(e.Endpoints, ep.GetName())
	}
	if doc == nil || len(e.Form.Errors) > 0 {
		return nil
	}
	st, err := toStruct(doc)
	if err != nil {
		e.Problem = err.Error()
		return nil
	}
	v, err := vehov1.NewPolicyServiceClient(s.conn).ValidatePolicy(ctx, &vehov1.ValidatePolicyRequest{Policy: st})
	if err != nil {
		return err
	}
	if !v.GetValid() {
		e.Problem = v.GetCode() + ": " + v.GetMessage()
	}
	return nil
}

// editorPost is POST /ui/policies/editor (the whole editor: a tab
// switched) and /ui/policies/editor/sync (as the person types: the
// messages, and the other tab out of band, so that the focus stays).
func (s *Server) editorPost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.message(w, r, http.StatusUnprocessableEntity, "Policy", "The form cannot be read.")
		return
	}
	e, doc := edit(r.PostForm)
	if err := s.fill(call(r, current(r)), &e, doc); err != nil {
		s.apiError(w, r, err)
		return
	}
	name := "policy-editor"
	if strings.HasSuffix(r.URL.Path, "/sync") {
		name, e.OOB = "policy-editor-sync", true
	}
	s.fragment(w, r, http.StatusOK, name, e)
}

// editedPolicy is the document of a posted editor, or the refusal for the
// person.
func editedPolicy(f url.Values) (*structpb.Struct, error) {
	e, doc := edit(f)
	switch {
	case e.JSONError != "":
		return nil, refusal("The policy is not valid JSON: " + e.JSONError)
	case len(e.Form.Errors) > 0:
		return nil, refusal("Correct the policy's fields marked in the form.")
	}
	st, err := toStruct(doc)
	if err != nil {
		return nil, refusal("The policy cannot be read: " + err.Error())
	}
	return st, nil
}

// policies is GET /ui/policies: the named policies, each at its latest
// version.
func (s *Server) policies(w http.ResponseWriter, r *http.Request) {
	list, err := vehov1.NewPolicyServiceClient(s.conn).ListPolicies(call(r, current(r)), &vehov1.ListPoliciesRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Policies", "/ui/policies")
	p.Content = list.GetPolicies()
	s.page(w, r, http.StatusOK, "policies", p)
}

type policyPage struct {
	Policy   *vehov1.Policy
	Latest   int32
	Versions []int32 // newest first
	Document string
	Grants   []*vehov1.Grant // and an empty one last
}

// policyShow is GET /ui/policies/{name}[?version=n]: a version's document,
// the versions, the grants.
func (s *Server) policyShow(w http.ResponseWriter, r *http.Request) {
	ctx, name := call(r, current(r)), r.PathValue("name")
	pc := vehov1.NewPolicyServiceClient(s.conn)
	latest, err := pc.GetPolicy(ctx, &vehov1.GetPolicyRequest{Name: name})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	pp := policyPage{Policy: latest, Latest: latest.GetVersion()}
	if v, err := strconv.ParseInt(r.URL.Query().Get("version"), 10, 32); err == nil && int32(v) != latest.GetVersion() {
		if pp.Policy, err = pc.GetPolicy(ctx, &vehov1.GetPolicyRequest{Name: name, Version: int32(v)}); err != nil {
			s.apiError(w, r, err)
			return
		}
	}
	for v := pp.Latest; v > 0; v-- {
		pp.Versions = append(pp.Versions, v)
	}
	doc, _ := fromJSON(protojson.Format(pp.Policy.GetPolicy()))
	pp.Document = canonical(doc)
	grants, err := pc.GetGrants(ctx, &vehov1.PolicyName{Name: name})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	pp.Grants = append(grants.GetGrants(), &vehov1.Grant{}) // a row to add one
	p := s.frame(r, "Policy "+name, "/ui/policies")
	p.Content = pp
	s.page(w, r, http.StatusOK, "policy", p)
}

type policyEditPage struct {
	Name   string // "" for a new policy
	Editor editor
}

// policyEdit is GET /ui/policies/new and /ui/policies/{name}/edit: the
// editor, empty or over the latest version.
func (s *Server) policyEdit(w http.ResponseWriter, r *http.Request) {
	ctx, name := call(r, current(r)), r.PathValue("name")
	f := url.Values{"tab": {"json"}, "show": {"form"}, "document": {`{"destinations": []}`}}
	if name != "" {
		pol, err := vehov1.NewPolicyServiceClient(s.conn).GetPolicy(ctx, &vehov1.GetPolicyRequest{Name: name})
		if err != nil {
			s.apiError(w, r, err)
			return
		}
		f.Set("document", protojson.Format(pol.GetPolicy()))
	}
	e, doc := edit(f)
	if err := s.fill(ctx, &e, doc); err != nil {
		s.apiError(w, r, err)
		return
	}
	title := "New policy"
	if name != "" {
		title = "New version of " + name
	}
	p := s.frame(r, title, "/ui/policies")
	p.Content = policyEditPage{Name: name, Editor: e}
	s.page(w, r, http.StatusOK, "policy-edit", p)
}

// policyCreate is POST /ui/policies: a policy's new version (its first
// for a new name).
func (s *Server) policyCreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.message(w, r, http.StatusUnprocessableEntity, "Policy", "The form cannot be read.")
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	if name == "" {
		s.message(w, r, http.StatusUnprocessableEntity, "Policy", "Give the policy a name.")
		return
	}
	st, err := editedPolicy(r.PostForm)
	if err != nil {
		s.message(w, r, http.StatusUnprocessableEntity, "Policy", err.Error())
		return
	}
	pol, err := vehov1.NewPolicyServiceClient(s.conn).CreatePolicy(call(r, current(r)), &vehov1.CreatePolicyRequest{Name: name, Policy: st})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, "/ui/policies/"+url.PathEscape(pol.GetName()))
}

// policyGrants is POST /ui/policies/{name}/grants: every grant of the
// policy, as the rows of the form (an empty row is none).
func (s *Server) policyGrants(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.message(w, r, http.StatusUnprocessableEntity, "Grants", "The form cannot be read.")
		return
	}
	name := r.PathValue("name")
	req := &vehov1.SetGrantsRequest{Name: name}
	grantees, perms := r.PostForm["grantee"], r.PostForm["permission"]
	for i := range grantees {
		g := strings.TrimSpace(grantees[i])
		if g == "" {
			continue
		}
		req.Grants = append(req.Grants, &vehov1.Grant{Grantee: g, Permission: at(perms, i)})
	}
	if _, err := vehov1.NewPolicyServiceClient(s.conn).SetGrants(call(r, current(r)), req); err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, "/ui/policies/"+url.PathEscape(name))
}
