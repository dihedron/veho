//go:build integration

package api

import (
	"context"
	"net/http"
	"testing"
	"uuid"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/internal/authz"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func withRole(ctx context.Context, role string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, "x-veho-role", role)
}

// AU-T4: a submitter submits under its grant and handles its own jobs only;
// another's job is 404 and not listed; a retry needs the grant still; view
// shows the policy's jobs, and cancels none of them.
func TestSubmitterJobs(t *testing.T) {
	f := setupIdentities(t, Options{})
	admin := f.keys["a-admin"]
	if r := f.rest(t, "POST", "/v1/policies", admin, map[string]any{"name": "geo", "policy": geo("g/x")}); r.code != http.StatusOK {
		t.Fatalf("policy: %d %v", r.code, r.body)
	}
	alice, aliceName := f.keyAs(t, &f.a, authz.Submitter, "alice-"+uuid.New().String()[:8])
	bob, bobName := f.keyAs(t, &f.a, authz.Submitter, "bob-"+uuid.New().String()[:8])
	grant := func(gs ...map[string]string) {
		t.Helper()
		if r := f.rest(t, "PUT", "/v1/policies/geo/grants", admin, map[string]any{"grants": gs}); r.code != http.StatusOK {
			t.Fatalf("set grants: %d %v", r.code, r.body)
		}
	}
	grant(map[string]string{"grantee": aliceName, "permission": "submit"}, map[string]string{"grantee": bobName, "permission": "submit"})
	submit := func(key string) string {
		t.Helper()
		r := f.rest(t, "POST", "/v1/jobs", key, byRef("geo", 0))
		if r.code != http.StatusAccepted {
			t.Fatalf("submit: %d %v", r.code, r.body)
		}
		return r.body["id"].(string)
	}
	mine, theirs := submit(alice), submit(bob)

	if r := f.rest(t, "GET", "/v1/jobs/"+mine, alice, nil); r.code != http.StatusOK {
		t.Errorf("its own job: %d", r.code)
	}
	for _, p := range []string{"", "/transfers", "/objects"} {
		if r := f.rest(t, "GET", "/v1/jobs/"+theirs+p, alice, nil); r.code != http.StatusNotFound {
			t.Errorf("another's job%s: %d", p, r.code)
		}
	}
	listed := func(key string) map[string]bool {
		t.Helper()
		r := f.rest(t, "GET", "/v1/jobs", key, nil)
		if r.code != http.StatusOK {
			t.Fatalf("list: %d %v", r.code, r.body)
		}
		out := map[string]bool{}
		jobs, _ := r.body["jobs"].([]any)
		for _, j := range jobs {
			out[j.(map[string]any)["id"].(string)] = true
		}
		return out
	}
	if l := listed(alice); !l[mine] || l[theirs] {
		t.Errorf("alice lists %v", l)
	}
	list, err := f.grpc(t).ListJobs(as(alice), &vehov1.ListJobsRequest{})
	if err != nil || len(list.GetJobs()) != 1 || list.GetJobs()[0].GetId() != mine {
		t.Errorf("alice lists over gRPC: %v %v", list, err)
	}
	if r := f.rest(t, "POST", "/v1/jobs/"+theirs+":cancel", alice, map[string]any{}); r.code != http.StatusNotFound {
		t.Errorf("cancel another's job: %d", r.code)
	}
	if r := f.rest(t, "POST", "/v1/jobs/"+mine+":cancel", alice, map[string]any{}); r.code != http.StatusAccepted {
		t.Errorf("cancel its own job: %d %v", r.code, r.body)
	}
	if r := f.rest(t, "POST", "/v1/jobs/"+mine+":retry", alice, map[string]any{}); r.code == http.StatusNotFound || r.code == http.StatusForbidden {
		t.Errorf("retry its own job: %d %v", r.code, r.body)
	}

	// view: bob reads alice's job too, and cancels it not
	grant(map[string]string{"grantee": bobName, "permission": "view"})
	if r := f.rest(t, "GET", "/v1/jobs/"+mine, bob, nil); r.code != http.StatusOK {
		t.Errorf("view, another's job: %d", r.code)
	}
	if l := listed(bob); !l[mine] || !l[theirs] {
		t.Errorf("bob with view lists %v", l)
	}
	if r := f.rest(t, "POST", "/v1/jobs/"+mine+":cancel", bob, map[string]any{}); r.code != http.StatusForbidden {
		t.Errorf("view, cancel another's job: %d", r.code)
	}
	// alice's submit revoked: her own job is still hers, its retry is refused
	if r := f.rest(t, "POST", "/v1/jobs/"+mine+":retry", alice, map[string]any{}); r.code != http.StatusNotFound {
		t.Errorf("retry without submit: %d %v", r.code, r.body)
	}
	if r := f.rest(t, "GET", "/v1/jobs/"+mine, alice, nil); r.code != http.StatusOK {
		t.Errorf("its own job, after the grant: %d", r.code)
	}
	// an operator reaches every job
	if l := listed(f.keys["a-operator"]); !l[mine] || !l[theirs] {
		t.Errorf("an operator lists %v", l)
	}
}

// AU-T23: one role per call, named when several are available, never the
// union of two.
func TestRoleOfCall(t *testing.T) {
	f := setupIdentities(t, Options{})
	f.entitle(t, "oidc", f.iss, "carol", "", &f.a, authz.Reader)
	f.entitle(t, "oidc", f.iss, "", "ops", &f.a, authz.Operator, authz.Submitter)
	f.entitle(t, "oidc", f.iss, "dan", "", &f.a, authz.Reader)
	carol := f.token(t, "carol", map[string]any{"groups": []string{"ops"}})
	dan := f.token(t, "dan", nil)

	if r := f.rest(t, "GET", "/v1/jobs", carol, nil); r.code != http.StatusBadRequest || r.body["code"] != "role_required" {
		t.Errorf("several roles, none named: %d %v", r.code, r.body)
	}
	if r := f.rest(t, "GET", "/v1/jobs", dan, nil); r.code != http.StatusOK {
		t.Errorf("one role, none named: %d %v", r.code, r.body)
	}
	for _, role := range []string{authz.TenantAdmin, "nobody", "admin"} {
		r := f.rest(t, "GET", "/v1/jobs", carol, nil, "X-Veho-Role", role)
		if r.code != http.StatusForbidden || r.body["code"] != "not_entitled" {
			t.Errorf("the role %s: %d %v", role, r.code, r.body)
		}
	}
	// the reader reads endpoints, the operator cancels; neither does both
	if r := f.rest(t, "GET", "/v1/endpoints", carol, nil, "X-Veho-Role", authz.Reader); r.code != http.StatusOK {
		t.Errorf("as reader, endpoints: %d", r.code)
	}
	if r := f.rest(t, "GET", "/v1/endpoints", carol, nil, "X-Veho-Role", authz.Submitter); r.code != http.StatusForbidden {
		t.Errorf("as submitter, endpoints: %d", r.code)
	}
	if r := f.rest(t, "POST", "/v1/jobs", carol, job("x/y"), "X-Veho-Role", authz.Reader); r.code != http.StatusForbidden {
		t.Errorf("as reader, submit: %d", r.code)
	}
	who := f.rest(t, "GET", "/v1/whoami", carol, nil, "X-Veho-Role", authz.Operator)
	if who.code != http.StatusOK || who.body["role"] != authz.Operator || len(who.body["permissions"].([]any)) == 0 {
		t.Errorf("whoami as operator: %d %v", who.code, who.body)
	}

	// a service account has its one role
	key := f.keys["a-operator"]
	if r := f.rest(t, "GET", "/v1/jobs", key, nil, "X-Veho-Role", authz.Operator); r.code != http.StatusOK {
		t.Errorf("a key naming its role: %d", r.code)
	}
	if r := f.rest(t, "GET", "/v1/jobs", key, nil, "X-Veho-Role", authz.TenantAdmin); r.code != http.StatusForbidden {
		t.Errorf("a key naming another role: %d", r.code)
	}
	_, err := f.grpc(t).ListJobs(withRole(as(key), authz.Reader), &vehov1.ListJobsRequest{})
	if status.Code(err) != codes.PermissionDenied {
		t.Errorf("a key naming another role over gRPC: %v", err)
	}
}
