// Package authz is veho's permission model (veho-authentication.md §3): a
// permission is entity · action · scope, and a role is a set of them, built
// in or defined by a tenant.
package authz

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Scope is how far a permission reaches; a wider scope includes the
// narrower ones (own < granted < tenant). Platform reaches the platform's
// own entities, never a tenant's.
type Scope int

const (
	None Scope = iota
	Own
	Granted
	Tenant
	Platform
)

var scopeNames = [...]string{None: "", Own: "own", Granted: "granted", Tenant: "tenant", Platform: "platform"}

func (s Scope) String() string { return scopeNames[s] }

func parseScope(s string) (Scope, bool) {
	i := slices.Index(scopeNames[:], s)
	return Scope(i), i > 0
}

// Entry is one entity and action of the catalogue, with the scopes it
// supports.
type Entry struct {
	Entity, Action string
	Scopes         []Scope
}

var (
	ownGrantedTenant = []Scope{Own, Granted, Tenant}
	ownTenant        = []Scope{Own, Tenant}
	grantedTenant    = []Scope{Granted, Tenant}
	tenantOnly       = []Scope{Tenant}
	tenantPlatform   = []Scope{Tenant, Platform}
	platformOnly     = []Scope{Platform}
)

// catalogue is §3.2's table, in its order.
var catalogue = func() []Entry {
	var out []Entry
	add := func(entity string, scopes []Scope, actions ...string) {
		for _, a := range actions {
			out = append(out, Entry{entity, a, scopes})
		}
	}
	add("job", ownGrantedTenant, "list", "read", "submit")
	add("job", ownTenant, "cancel", "retry")
	add("policy", grantedTenant, "list", "read", "create", "delete", "grant")
	add("endpoint", tenantOnly, "list", "read", "create", "update", "delete", "test")
	add("secret", tenantOnly, "list", "read", "write", "delete")
	add("webhook", tenantOnly, "list", "read", "create", "update", "delete", "rotate", "test")
	add("entitlement", tenantOnly, "list", "read", "create", "delete")
	add("role", tenantOnly, "list", "read", "create", "update", "delete")
	add("serviceaccount", tenantPlatform, "list", "read", "create", "update", "delete", "key-create", "key-list", "key-revoke")
	add("settings", tenantOnly, "read", "update")
	add("managedaccess", ownTenant, "list", "read", "put", "delete")
	// suspending contains an integrator: never its own (§9)
	add("managedaccess", tenantOnly, "suspend")
	add("tenant", platformOnly, "list", "read", "create", "update", "delete")
	add("location", platformOnly, "list", "read", "create", "delete")
	add("session", platformOnly, "list", "delete")
	// a development deployment's local users (veho-deployment-modes.md §4)
	add("localuser", platformOnly, "list", "create", "update", "delete")
	return out
}()

var byPerm = func() map[string]Entry {
	m := map[string]Entry{}
	for _, e := range catalogue {
		m[e.Entity+"."+e.Action] = e
	}
	return m
}()

// Catalogue is every entity and action, with their scopes.
func Catalogue() []Entry { return slices.Clone(catalogue) }

// Parse reads entity.action:scope.
func Parse(s string) (string, Scope, error) {
	perm, sc, ok := strings.Cut(s, ":")
	e, known := byPerm[perm]
	if !ok || !known {
		return "", None, fmt.Errorf("authz: %q: no such entity and action", s)
	}
	scope, ok := parseScope(sc)
	if !ok || !slices.Contains(e.Scopes, scope) {
		return "", None, fmt.Errorf("authz: %q: %s supports the scopes %v", s, perm, e.Scopes)
	}
	return perm, scope, nil
}

// Role is a set of permissions: entity.action to its widest scope.
type Role struct {
	Name    string
	Builtin bool
	Perms   map[string]Scope
}

// Scope is the scope at which r holds perm (entity.action), None without.
func (r Role) Scope(perm string) Scope { return r.Perms[perm] }

// Strings is r's permissions as entity.action:scope, sorted.
func (r Role) Strings() []string {
	out := make([]string, 0, len(r.Perms))
	for p, s := range r.Perms {
		out = append(out, p+":"+s.String())
	}
	slices.Sort(out)
	return out
}

// Covers is true when r holds every permission of o at least as widely:
// what an author must hold to put o's permissions in a role (§3.4).
func (r Role) Covers(o Role) bool {
	for p, s := range o.Perms {
		if r.Perms[p] < s {
			return false
		}
	}
	return true
}

// MayChange is true when r may change a role from old to new (§3.4): r
// holds every permission that is added or widened at its new scope, and
// every one that is removed or narrowed at its old scope.
func (r Role) MayChange(old, new Role) bool {
	for p, n := range new.Perms {
		if o := old.Perms[p]; n > o && r.Perms[p] < n {
			return false
		}
	}
	for p, o := range old.Perms {
		if n := new.Perms[p]; n < o && r.Perms[p] < o {
			return false
		}
	}
	return true
}

// WorkloadSafe is true when a SPIFFE pattern may carry r (§8.1): every
// permission is on jobs, or reads policies, at own or granted.
func (r Role) WorkloadSafe() bool {
	for p, s := range r.Perms {
		if s > Granted || !strings.HasPrefix(p, "job.") && p != "policy.list" && p != "policy.read" {
			return false
		}
	}
	return true
}

// The built-in roles (§3.3).
const (
	TenantAdmin   = "tenant-admin"
	Operator      = "operator"
	Reader        = "reader"
	Submitter     = "submitter"
	Integrator    = "integrator"
	PlatformAdmin = "platform-admin"
)

var builtins = func() map[string]Role {
	all := func(scope Scope, entities ...string) []string {
		var out []string
		for _, e := range catalogue {
			if slices.Contains(entities, e.Entity) {
				out = append(out, e.Entity+"."+e.Action+":"+scope.String())
			}
		}
		return out
	}
	defs := map[string][]string{
		TenantAdmin: all(Tenant, "job", "policy", "endpoint", "secret", "webhook", "entitlement", "role", "serviceaccount", "settings", "managedaccess"),
		Operator: {"job.submit:granted", "job.list:tenant", "job.read:tenant", "job.cancel:tenant", "job.retry:tenant",
			"policy.list:tenant", "policy.read:tenant", "policy.create:granted", "policy.delete:granted", "policy.grant:granted",
			"endpoint.list:tenant", "endpoint.read:tenant"},
		Reader: {"job.list:tenant", "job.read:tenant", "policy.list:tenant", "policy.read:tenant", "endpoint.list:tenant", "endpoint.read:tenant"},
		Submitter: {"job.submit:granted", "job.list:granted", "job.read:granted", "job.cancel:own", "job.retry:own",
			"policy.list:granted", "policy.read:granted"},
		Integrator: {"managedaccess.list:own", "managedaccess.read:own", "managedaccess.put:own", "managedaccess.delete:own",
			"policy.list:tenant", "policy.read:tenant"},
		PlatformAdmin: all(Platform, "tenant", "location", "serviceaccount", "session", "localuser"),
	}
	out := map[string]Role{}
	for n, ps := range defs {
		r, err := build(n, ps)
		if err != nil {
			panic(err)
		}
		r.Builtin = true
		out[n] = r
	}
	return out
}()

// Builtin is the built-in role name.
func Builtin(name string) (Role, bool) {
	r, ok := builtins[name]
	return r, ok
}

// BuiltinNames is the built-in roles' names, sorted.
func BuiltinNames() []string { return slices.Sorted(maps.Keys(builtins)) }

// TenantRoles is the built-in roles that a tenant's entitlements and service
// accounts may name: all but platform-admin.
func TenantRoles() []string {
	return slices.DeleteFunc(BuiltinNames(), func(n string) bool { return n == PlatformAdmin })
}

var validName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// ErrName refuses a custom role's name.
var ErrName = errors.New("authz: a role's name is [a-z][a-z0-9-]{0,62} and not a built-in one")

// New is a tenant's custom role: permissions from the catalogue, at most at
// tenant scope (§3.4).
func New(name string, perms []string) (Role, error) {
	if !validName.MatchString(name) || builtins[name].Name != "" {
		return Role{}, ErrName
	}
	r, err := build(name, perms)
	if err != nil {
		return Role{}, err
	}
	for p, s := range r.Perms {
		if s > Tenant {
			return Role{}, fmt.Errorf("authz: %s:%s: a tenant's role reaches its tenant at most", p, s)
		}
	}
	return r, nil
}

func build(name string, perms []string) (Role, error) {
	r := Role{Name: name, Perms: map[string]Scope{}}
	for _, s := range perms {
		p, sc, err := Parse(s)
		if err != nil {
			return Role{}, err
		}
		r.Perms[p] = max(r.Perms[p], sc)
	}
	return r, nil
}

// Stored is a tenant's role as the database holds it: the entries that the
// catalogue no longer knows, or that reach past the tenant, give nothing.
func Stored(name string, perms []string) Role {
	r := Role{Name: name, Perms: map[string]Scope{}}
	for _, s := range perms {
		if p, sc, err := Parse(s); err == nil && sc <= Tenant {
			r.Perms[p] = max(r.Perms[p], sc)
		}
	}
	return r
}
