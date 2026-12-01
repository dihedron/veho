package authz

import (
	"slices"
	"testing"
)

func TestParse(t *testing.T) {
	for _, c := range []struct {
		in    string
		perm  string
		scope Scope
		ok    bool
	}{
		{"job.submit:granted", "job.submit", Granted, true},
		{"job.read:own", "job.read", Own, true},
		{"endpoint.create:tenant", "endpoint.create", Tenant, true},
		{"tenant.create:platform", "tenant.create", Platform, true},
		{"job.cancel:granted", "", 0, false},    // cancel: own or tenant only
		{"endpoint.read:own", "", 0, false},     // endpoints have no owner
		{"job.fly:tenant", "", 0, false},        // no such action
		{"robot.read:tenant", "", 0, false},     // no such entity
		{"job.read:everywhere", "", 0, false},   // no such scope
		{"job.read", "", 0, false},              // no scope
		{"job.read:tenant:extra", "", 0, false}, // trailing
		{"tenant.create:tenant", "", 0, false},  // a platform entity
		{"serviceaccount.create:platform", "serviceaccount.create", Platform, true},
	} {
		perm, scope, err := Parse(c.in)
		if (err == nil) != c.ok || perm != c.perm || scope != c.scope {
			t.Errorf("Parse(%q) = %q, %v, %v; want %q, %v, ok=%v", c.in, perm, scope, err, c.perm, c.scope, c.ok)
		}
	}
}

func TestBuiltin(t *testing.T) {
	for _, c := range []struct {
		role, perm string
		want       Scope
	}{
		{TenantAdmin, "secret.write", Tenant},
		{TenantAdmin, "job.submit", Tenant},
		{TenantAdmin, "tenant.create", None},
		{Operator, "job.cancel", Tenant},
		{Operator, "job.submit", Granted},
		{Operator, "endpoint.create", None},
		{Reader, "job.read", Tenant},
		{Reader, "job.submit", None},
		{Reader, "secret.list", None},
		{Submitter, "job.submit", Granted},
		{Submitter, "job.read", Granted},
		{Submitter, "job.cancel", Own},
		{Submitter, "policy.read", Granted},
		{Submitter, "endpoint.read", None},
		{Integrator, "managedaccess.put", Own},
		{Integrator, "policy.read", Tenant},
		{Integrator, "job.read", None},
		{PlatformAdmin, "tenant.create", Platform},
		{PlatformAdmin, "serviceaccount.key-create", Platform},
		{PlatformAdmin, "job.read", None},
	} {
		r, ok := Builtin(c.role)
		if !ok {
			t.Fatalf("no built-in %s", c.role)
		}
		if got := r.Scope(c.perm); got != c.want {
			t.Errorf("%s %s = %v, want %v", c.role, c.perm, got, c.want)
		}
	}
	if _, ok := Builtin("admin"); ok {
		t.Error("admin is no built-in role any more")
	}
	// every built-in permission is in the catalogue
	for _, n := range BuiltinNames() {
		r, _ := Builtin(n)
		for _, s := range r.Strings() {
			if _, _, err := Parse(s); err != nil {
				t.Errorf("%s: %s: %v", n, s, err)
			}
		}
	}
}

func TestNew(t *testing.T) {
	r, err := New("triage", []string{"job.read:tenant", "job.cancel:tenant", "job.read:own"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Scope("job.read") != Tenant || r.Scope("job.cancel") != Tenant || r.Builtin {
		t.Errorf("triage = %+v", r)
	}
	if got := r.Strings(); !slices.Equal(got, []string{"job.cancel:tenant", "job.read:tenant"}) {
		t.Errorf("Strings = %v", got)
	}
	for _, bad := range [][]string{{"tenant.create:platform"}, {"serviceaccount.create:platform"}, {"job.fly:tenant"}} {
		if _, err := New("x", bad); err == nil {
			t.Errorf("New(%v) accepted", bad)
		}
	}
	for _, name := range []string{"", "Admin", "reader", "tenant-admin", "9lives", "a_b"} {
		if _, err := New(name, nil); err == nil {
			t.Errorf("name %q accepted", name)
		}
	}
}

func TestWorkloadSafe(t *testing.T) {
	sub, _ := Builtin(Submitter)
	if !sub.WorkloadSafe() {
		t.Error("submitter is workload-safe")
	}
	for _, n := range []string{Reader, Operator, TenantAdmin, Integrator, PlatformAdmin} {
		r, _ := Builtin(n)
		if r.WorkloadSafe() {
			t.Errorf("%s is not workload-safe", n)
		}
	}
	r, _ := New("lookup", []string{"policy.read:granted", "job.read:own"})
	if !r.WorkloadSafe() {
		t.Error("lookup is workload-safe")
	}
	r, _ = New("mgr", []string{"policy.create:granted"})
	if r.WorkloadSafe() {
		t.Error("policy.create is not workload-safe")
	}
}

func TestCovers(t *testing.T) {
	admin, _ := Builtin(TenantAdmin)
	op, _ := Builtin(Operator)
	sub, _ := Builtin(Submitter)
	if !admin.Covers(op) || !admin.Covers(sub) || !op.Covers(sub) {
		t.Error("wider roles cover narrower ones")
	}
	if sub.Covers(op) || op.Covers(admin) {
		t.Error("a narrower role covers a wider one")
	}
}
