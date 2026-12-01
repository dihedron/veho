//go:build integration

package api

import (
	"context"
	"crypto/tls"
	"net/http"
	"strings"
	"testing"
	"time"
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

// AU-T22: a tenant's own roles: no escalation, by a role or by giving one;
// the catalogue only; a role in use stays; a change applies at the next call
// and ends a watch it no longer allows.
func TestCustomRoles(t *testing.T) {
	f := setupIdentities(t, Options{Reauthorise: 300 * time.Millisecond})
	admin := f.keys["a-admin"]
	role := func(key, method, path string, body any) reply {
		t.Helper()
		return f.rest(t, method, path, key, body)
	}
	if r := role(admin, "POST", "/v1/roles", map[string]any{"name": "triage", "permissions": []string{"job.read:tenant", "job.cancel:tenant", "job.list:tenant"}}); r.code != http.StatusOK {
		t.Fatalf("create triage: %d %v", r.code, r.body)
	}
	for _, c := range []struct {
		body map[string]any
		code int
	}{
		{map[string]any{"name": "bad", "permissions": []string{"job.fly:tenant"}}, http.StatusBadRequest},
		{map[string]any{"name": "bad", "permissions": []string{"tenant.create:platform"}}, http.StatusBadRequest},
		{map[string]any{"name": "Bad", "permissions": []string{}}, http.StatusBadRequest},
		{map[string]any{"name": authz.Reader, "permissions": []string{}}, http.StatusConflict},
		{map[string]any{"name": "triage", "permissions": []string{}}, http.StatusConflict},
	} {
		if r := role(admin, "POST", "/v1/roles", c.body); r.code != c.code {
			t.Errorf("create %v: %d %v", c.body, r.code, r.body)
		}
	}
	if r := role(admin, "GET", "/v1/roles", nil); r.code != http.StatusOK || len(r.body["roles"].([]any)) != len(authz.TenantRoles())+1 {
		t.Errorf("list: %d %v", r.code, r.body)
	}
	if r := role(admin, "PATCH", "/v1/roles/"+authz.Operator, map[string]any{"permissions": []string{}}); r.code != http.StatusBadRequest {
		t.Errorf("change a built-in role: %d", r.code)
	}

	// a role manager makes roles within its own rights only
	if r := role(admin, "POST", "/v1/roles", map[string]any{"name": "rolemgr", "permissions": []string{"role.create:tenant", "role.update:tenant",
		"role.read:tenant", "job.read:tenant", "job.list:tenant", "entitlement.create:tenant"}}); r.code != http.StatusOK {
		t.Fatalf("create rolemgr: %d %v", r.code, r.body)
	}
	mgr := f.key(t, &f.a, "rolemgr", "mgr")
	if r := role(mgr, "POST", "/v1/roles", map[string]any{"name": "wide", "permissions": []string{"endpoint.create:tenant"}}); r.code != http.StatusForbidden {
		t.Errorf("escalation by a new role: %d %v", r.code, r.body)
	}
	if r := role(mgr, "POST", "/v1/roles", map[string]any{"name": "narrow", "permissions": []string{"job.read:own"}}); r.code != http.StatusOK {
		t.Errorf("a role within its rights: %d %v", r.code, r.body)
	}
	if r := role(mgr, "PATCH", "/v1/roles/triage", map[string]any{"permissions": []string{"job.read:tenant"}}); r.code != http.StatusForbidden {
		t.Errorf("removing job.cancel, which it lacks: %d %v", r.code, r.body)
	}
	for _, give := range []string{authz.TenantAdmin, "triage"} {
		r := role(mgr, "POST", "/v1/admin/entitlements", map[string]any{"kind": "oidc", "issuer": f.iss, "subject": "eve", "roles": []string{give}})
		if r.code != http.StatusForbidden {
			t.Errorf("giving %s, wider than its own: %d %v", give, r.code, r.body)
		}
	}
	if r := role(admin, "POST", "/v1/admin/entitlements", map[string]any{"kind": "oidc", "issuer": f.iss, "subject": "eve", "roles": []string{"nosuch"}}); r.code != http.StatusBadRequest {
		t.Errorf("an unknown role: %d %v", r.code, r.body)
	}

	// in use, then free
	e := role(admin, "POST", "/v1/admin/entitlements", map[string]any{"kind": "oidc", "issuer": f.iss, "subject": "eve", "roles": []string{"triage"}})
	if e.code != http.StatusOK {
		t.Fatalf("entitle eve: %d %v", e.code, e.body)
	}
	if r := role(admin, "DELETE", "/v1/roles/triage", nil); r.code != http.StatusConflict {
		t.Errorf("delete a role in use: %d %v", r.code, r.body)
	}
	if r := role(admin, "DELETE", "/v1/admin/entitlements/"+e.body["id"].(string), nil); r.code != http.StatusOK {
		t.Fatalf("delete the entitlement: %d", r.code)
	}
	if r := role(admin, "DELETE", "/v1/roles/triage", nil); r.code != http.StatusOK {
		t.Errorf("delete a free role: %d %v", r.code, r.body)
	}

	// a change applies at the next call, and ends a watch it no longer allows
	if r := role(admin, "POST", "/v1/roles", map[string]any{"name": "watcher", "permissions": []string{"job.read:tenant"}}); r.code != http.StatusOK {
		t.Fatal(r.body)
	}
	w := f.key(t, &f.a, "watcher", "w")
	if r := role(w, "GET", "/v1/endpoints", nil); r.code != http.StatusForbidden {
		t.Errorf("before the change: %d", r.code)
	}
	if r := role(admin, "PATCH", "/v1/roles/watcher", map[string]any{"permissions": []string{"job.read:tenant", "endpoint.list:tenant"}}); r.code != http.StatusOK {
		t.Fatal(r.body)
	}
	if r := role(w, "GET", "/v1/endpoints", nil); r.code != http.StatusOK {
		t.Errorf("after the change: %d", r.code)
	}
	stream, err := f.grpc(t).WatchJob(as(w), &vehov1.JobRef{Id: f.running(t, f.a)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	role(admin, "PATCH", "/v1/roles/watcher", map[string]any{"permissions": []string{"endpoint.list:tenant"}})
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := stream.Recv(); err != nil {
			if status.Code(err) != codes.Unauthenticated {
				t.Errorf("the watch ended with %v", err)
			}
			return
		}
	}
	t.Error("the watch outlived the change of its role")
}

// AU-T10: patterns of SPIFFE IDs: matched whole, in their trust domain,
// with workload-safe roles only, at most 1000 a tenant.
func TestSPIFFEPatterns(t *testing.T) {
	f := setupIdentities(t, Options{})
	admin := f.keys["a-admin"]
	ent := func(key string, body map[string]any) reply {
		t.Helper()
		return f.rest(t, "POST", "/v1/admin/entitlements", key, body)
	}
	pattern := `spiffe://veho\.test/ns/ingest-[a-z0-9]+`
	for _, c := range []struct {
		body map[string]any
		code int
	}{
		{map[string]any{"kind": "spiffe", "issuer": td, "subject_pattern": pattern, "roles": []string{authz.Reader}}, http.StatusBadRequest},
		{map[string]any{"kind": "spiffe", "issuer": td, "subject_pattern": ")|(", "roles": []string{authz.Submitter}}, http.StatusBadRequest},
		{map[string]any{"kind": "spiffe", "issuer": td, "subject_pattern": strings.Repeat("a", 513), "roles": []string{authz.Submitter}}, http.StatusBadRequest},
		{map[string]any{"kind": "oidc", "issuer": f.iss, "subject_pattern": "x", "roles": []string{authz.Submitter}}, http.StatusBadRequest},
		{map[string]any{"kind": "spiffe", "issuer": td, "subject": "spiffe://veho.test/x", "subject_pattern": "x", "roles": []string{authz.Submitter}}, http.StatusBadRequest},
		{map[string]any{"kind": "spiffe", "issuer": td, "subject_pattern": pattern, "roles": []string{authz.Submitter}}, http.StatusOK},
	} {
		if r := ent(admin, c.body); r.code != c.code {
			t.Errorf("%v: %d %v", c.body, r.code, r.body)
		}
	}
	// a custom role: workload-safe, then it may not widen while a pattern names it
	if r := f.rest(t, "POST", "/v1/roles", admin, map[string]any{"name": "lookup", "permissions": []string{"job.read:own", "job.list:own"}}); r.code != http.StatusOK {
		t.Fatal(r.body)
	}
	if r := f.rest(t, "POST", "/v1/roles", admin, map[string]any{"name": "peek", "permissions": []string{"endpoint.read:tenant"}}); r.code != http.StatusOK {
		t.Fatal(r.body)
	}
	if r := ent(admin, map[string]any{"kind": "spiffe", "issuer": td, "subject_pattern": `spiffe://veho\.test/lookup/.+`, "roles": []string{"peek"}}); r.code != http.StatusBadRequest {
		t.Errorf("a custom role that is not workload-safe: %d", r.code)
	}
	if r := ent(admin, map[string]any{"kind": "spiffe", "issuer": td, "subject_pattern": `spiffe://veho\.test/lookup/.+`, "roles": []string{"lookup"}}); r.code != http.StatusOK {
		t.Errorf("a custom workload-safe role: %d %v", r.code, r.body)
	}
	if r := f.rest(t, "PATCH", "/v1/roles/lookup", admin, map[string]any{"permissions": []string{"job.read:own", "endpoint.read:tenant"}}); r.code != http.StatusConflict {
		t.Errorf("widening a role a pattern names: %d %v", r.code, r.body)
	}

	jwt := func(id string) string {
		return f.svidKey.sign(t, map[string]any{"sub": id, "aud": audience, "exp": time.Now().Add(time.Hour).Unix()})
	}
	for id, want := range map[string]int{
		"spiffe://veho.test/ns/ingest-7":         http.StatusOK,
		"spiffe://veho.test/ns/ingest-7/sidecar": http.StatusForbidden, // a suffix
		"spiffe://veho.test/x/ns/ingest-7":       http.StatusForbidden,
		"spiffe://veho.test/ns/ingest-UPPER":     http.StatusForbidden,
		"spiffe://veho.test/lookup/a":            http.StatusOK,
	} {
		if r := f.rest(t, "GET", "/v1/jobs", jwt(id), nil); r.code != want {
			t.Errorf("%s: %d %v", id, r.code, r.body)
		}
	}
	// the same path in another trust domain is another identity
	f.client = f.fed.svid(t, "spiffe://fed.test/ns/ingest-7")
	if r := f.rest(t, "GET", "/v1/jobs", "", nil); r.code != http.StatusForbidden {
		t.Errorf("another trust domain: %d", r.code)
	}
	f.client = nil

	// the 1001st pattern of a tenant
	if _, err := f.migrator.Exec(context.Background(), `insert into veho.entitlements (tenant_id, kind, issuer, subject_pattern, roles)
		select $1, 'spiffe', 'veho.test', 'spiffe://veho\.test/p' || g, '{submitter}' from generate_series(1, 999) g`, f.b); err != nil {
		t.Fatal(err)
	}
	bAdmin := f.key(t, &f.b, authz.TenantAdmin, "b-admin")
	if r := ent(bAdmin, map[string]any{"kind": "spiffe", "issuer": td, "subject_pattern": "spiffe://veho\\.test/last", "roles": []string{authz.Submitter}}); r.code != http.StatusOK {
		t.Errorf("the 1000th pattern: %d %v", r.code, r.body)
	}
	if r := ent(bAdmin, map[string]any{"kind": "spiffe", "issuer": td, "subject_pattern": "spiffe://veho\\.test/over", "roles": []string{authz.Submitter}}); r.code != http.StatusTooManyRequests {
		t.Errorf("the 1001st pattern: %d %v", r.code, r.body)
	}
}

// AU-T11: two trust domains: an SVID of each works; one signed by the
// other's CA is refused (AU-12).
func TestTrustDomains(t *testing.T) {
	f := setupIdentities(t, Options{})
	own, fed := "spiffe://veho.test/ns/w-"+uuid.New().String()[:8], "spiffe://fed.test/ns/w-"+uuid.New().String()[:8]
	f.entitle(t, "spiffe", td, own, "", &f.a, authz.Reader)
	f.entitle(t, "spiffe", fedTD, fed, "", &f.a, authz.Reader)
	for name, c := range map[string]struct {
		cert *tls.Certificate
		code int
	}{
		"its own domain's":           {f.domain.svid(t, own), http.StatusOK},
		"the federated domain's":     {f.fed.svid(t, fed), http.StatusOK},
		"fed's ID, veho.test's CA":   {f.domain.svid(t, fed), http.StatusUnauthorized},
		"veho.test's ID, fed's CA":   {f.fed.svid(t, own), http.StatusUnauthorized},
		"an unknown domain, its own": {newTrustDomain(t, "else.test").svid(t, "spiffe://else.test/w"), http.StatusUnauthorized},
	} {
		f.client = c.cert
		if r := f.rest(t, "GET", "/v1/jobs", "", nil); r.code != c.code {
			t.Errorf("%s: %d %v", name, r.code, r.body)
		}
	}
}

// AU-T12, AU-T13: managed access: an integrator's own, idempotent, kept by
// SetGrants, contained by a tenant admin; an integrator may do nothing else.
func TestManagedAccess(t *testing.T) {
	f := setupIdentities(t, Options{Reauthorise: 300 * time.Millisecond})
	admin := f.keys["a-admin"]
	if r := f.rest(t, "POST", "/v1/policies", admin, map[string]any{"name": "geo", "policy": geo("g/x")}); r.code != http.StatusOK {
		t.Fatal(r.body)
	}
	integ, integName := f.keyAs(t, &f.a, authz.Integrator, "ligo-"+uuid.New().String()[:8])
	other := f.key(t, &f.a, authz.Integrator, "ligo-other")
	put := func(key string, perms ...string) reply {
		t.Helper()
		return f.rest(t, "PUT", "/v1/managed-access/b1", key, map[string]any{"trust_domain": td, "pattern": `spiffe://veho\.test/ns/w-[0-9]+`,
			"policy": "geo", "permissions": perms})
	}
	first := put(integ, "submit", "view")
	if first.code != http.StatusOK || first.body["owner"] != integName {
		t.Fatalf("put: %d %v", first.code, first.body)
	}
	if again := put(integ, "view", "submit"); again.code != http.StatusOK || again.body["updated_at"] != first.body["updated_at"] {
		t.Errorf("the same put again changed it: %v", again.body)
	}
	for _, bad := range [][]string{{"manage"}, {}} {
		if r := put(integ, bad...); r.code != http.StatusBadRequest {
			t.Errorf("permissions %v: %d", bad, r.code)
		}
	}

	// the workload submits under the policy
	workload := f.svidKey.sign(t, map[string]any{"sub": "spiffe://veho.test/ns/w-1", "aud": audience, "exp": time.Now().Add(time.Hour).Unix()})
	r := f.rest(t, "POST", "/v1/jobs", workload, byRef("geo", 0))
	if r.code != http.StatusAccepted {
		t.Fatalf("the workload submits: %d %v", r.code, r.body)
	}
	job := r.body["id"].(string)

	// another integrator neither sees nor deletes it; deleting its own
	// missing one succeeds
	if r := f.rest(t, "GET", "/v1/managed-access/b1", other, nil); r.code != http.StatusNotFound {
		t.Errorf("another integrator's get: %d", r.code)
	}
	if r := f.rest(t, "GET", "/v1/managed-access/b1?owner="+integName, other, nil); r.code != http.StatusNotFound {
		t.Errorf("another integrator names the owner: %d", r.code)
	}
	if r := f.rest(t, "DELETE", "/v1/managed-access/b1", other, nil); r.code != http.StatusOK {
		t.Errorf("another integrator's delete of its own missing one: %d", r.code)
	}
	if r := f.rest(t, "GET", "/v1/managed-access", admin, nil); r.code != http.StatusOK || len(r.body["accesses"].([]any)) != 1 {
		t.Errorf("an admin lists: %d %v", r.code, r.body)
	}

	// the ordinary calls keep it
	if r := f.rest(t, "PUT", "/v1/policies/geo/grants", admin, map[string]any{"grants": []any{}}); r.code != http.StatusOK {
		t.Fatalf("set grants: %d %v", r.code, r.body)
	}
	g := f.rest(t, "GET", "/v1/policies/geo/grants", admin, nil)
	if gs, _ := g.body["grants"].([]any); len(gs) != 2 || gs[0].(map[string]any)["managed"] != true {
		t.Errorf("the managed grants after SetGrants: %v", g.body)
	}
	if r := f.rest(t, "DELETE", "/v1/admin/entitlements/"+first.body["entitlement_id"].(string), admin, nil); r.code != http.StatusConflict || r.body["code"] != "managed" {
		t.Errorf("delete its entitlement: %d %v", r.code, r.body)
	}
	if r := f.rest(t, "DELETE", "/v1/policies/geo", admin, nil); r.code != http.StatusConflict {
		t.Errorf("delete its policy: %d", r.code)
	}

	// containment: suspended, the workload is out, and a put does not lift it
	ref := "/v1/managed-access/b1?owner=" + integName
	if r := f.rest(t, "POST", "/v1/managed-access/b1:suspend", integ, map[string]any{}); r.code != http.StatusForbidden {
		t.Errorf("an integrator suspends: %d", r.code)
	}
	if r := f.rest(t, "POST", "/v1/managed-access/b1:suspend", admin, map[string]any{"owner": integName}); r.code != http.StatusOK || r.body["suspended"] != true {
		t.Fatalf("suspend: %d %v", r.code, r.body)
	}
	if r := f.rest(t, "GET", "/v1/jobs/"+job, workload, nil); r.code != http.StatusForbidden {
		t.Errorf("the workload, suspended: %d", r.code)
	}
	put(integ, "submit")
	if r := f.rest(t, "GET", ref, admin, nil); r.body["suspended"] != true {
		t.Errorf("a put lifted the suspension: %v", r.body)
	}
	put(integ, "submit", "view")
	if r := f.rest(t, "POST", "/v1/managed-access/b1:resume", admin, map[string]any{"owner": integName}); r.code != http.StatusOK || r.body["suspended"] == true {
		t.Fatalf("resume: %d %v", r.code, r.body)
	}

	// deletion ends the workload's watch
	ctx := metadata.AppendToOutgoingContext(as(workload), "x-veho-tenant", f.tenant)
	w, err := f.grpc(t).WatchJob(ctx, &vehov1.JobRef{Id: job})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Recv(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if r := f.rest(t, "DELETE", "/v1/managed-access/b1", integ, nil); r.code != http.StatusOK {
			t.Errorf("delete: %d", r.code)
		}
	}
	ended := false
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		if _, err := w.Recv(); err != nil {
			ended = status.Code(err) == codes.Unauthenticated
			break
		}
	}
	if !ended {
		t.Error("the workload's watch outlived its access")
	}

	// AU-T13: an integrator reads policies, and nothing else
	for _, c := range []struct{ method, path string }{{"GET", "/v1/jobs"}, {"GET", "/v1/endpoints"}, {"GET", "/v1/admin/entitlements"}, {"GET", "/v1/roles"}} {
		if r := f.rest(t, c.method, c.path, integ, nil); r.code != http.StatusForbidden {
			t.Errorf("an integrator, %s %s: %d", c.method, c.path, r.code)
		}
	}
	if r := f.rest(t, "GET", "/v1/policies", integ, nil); r.code != http.StatusOK {
		t.Errorf("an integrator lists policies: %d", r.code)
	}
}
