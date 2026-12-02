// Package api serves veho's API (.specs/veho-api-server.md): gRPC and the
// REST gateway generated from api/veho/v1, on one TLS port, behind one chain
// of interceptors that authenticates, authorises and audits every call.
package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"uuid"

	"github.com/dihedron/veho/internal/authz"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Principal is the authenticated caller, with its active role.
type Principal struct {
	// Name is its identity name: key:<name>, oidc:<issuer>#<sub> or
	// spiffe://<id> (veho-authentication.md §3.1).
	Name string
	// Groups are its OIDC groups, as <issuer>#<group>.
	Groups []string
	// Entitlements are the entitlements that match it in its tenant: grants
	// to entitlement:<id> are its too (veho-authentication.md §3.1).
	Entitlements []uuid.UUID
	// Tenant is nil for a platform administrator.
	Tenant *uuid.UUID
	// Role is the active role (§4): its permissions decide.
	Role authz.Role
	// TenantName is the tenant's name, platform for none, or empty when the
	// call named none (WhoAmI).
	TenantName string
	// The verified identity behind it, for WhoAmI and step-up.
	id identity
	// mustChange: a local user whose password was reset may only change it;
	// token is the SHA-256 of its access token, which Logout revokes.
	mustChange bool
	token      []byte
}

// permIdentified, in the methods' permissions, is any verified identity:
// WhoAmI's, which may name no tenant.
const permIdentified = "identified"

// permInTenant, in the methods' permissions, is any role in a tenant.
const permInTenant = "in-tenant"

// scope is the scope at which p holds perm (entity.action).
func (p Principal) scope(perm string) authz.Scope { return p.Role.Scope(perm) }

// may is true when p holds perm at some scope.
func (p Principal) may(perm string) bool {
	switch perm {
	case permIdentified:
		return true
	case permInTenant:
		return p.Tenant != nil
	}
	return p.scope(perm) != authz.None
}

type principalKey struct{}

func withPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// principal is the caller of ctx; the interceptors guarantee one.
func principal(ctx context.Context) Principal {
	p, _ := ctx.Value(principalKey{}).(Principal)
	return p
}

// The format of an API key: veho_<id>_<secret> (§4.2).
const (
	keyPrefix   = "veho_"
	keyIDLen    = 12
	secretBytes = 32
)

// NewKey returns a new key, its ID and the hash of its secret, which is all
// the database keeps.
func NewKey() (token, id string, sum []byte) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, keyIDLen)
	_, _ = rand.Read(b) // never fails
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	secret := make([]byte, secretBytes)
	_, _ = rand.Read(secret)
	id = string(b)
	s := sha256.Sum256(secret)
	return keyPrefix + id + "_" + base64.RawURLEncoding.EncodeToString(secret), id, s[:]
}

// errBadKey is every refused key, whatever the reason: the caller learns
// nothing about which part was wrong.
var errBadKey = errors.New("invalid credentials")

// errTenantRequired, errRoleRequired and errNotEntitled refuse a verified
// identity that names no tenant, that names no role among several, or that
// has no entitlement to the tenant or role it names; whether that tenant or
// role exists does not show (veho-authentication.md §4).
var (
	errTenantRequired = errors.New("name a tenant: X-Veho-Tenant")
	errRoleRequired   = errors.New("name a role: X-Veho-Role")
	errNotEntitled    = errors.New("not entitled in this tenant, or to this role")
)

// parseKey splits a key into its ID and secret.
func parseKey(token string) (string, []byte, error) {
	rest, ok := strings.CutPrefix(token, keyPrefix)
	if !ok || len(rest) <= keyIDLen+1 || rest[keyIDLen] != '_' {
		return "", nil, errBadKey
	}
	secret, err := base64.RawURLEncoding.DecodeString(rest[keyIDLen+1:])
	if err != nil || len(secret) != secretBytes {
		return "", nil, errBadKey
	}
	return rest[:keyIDLen], secret, nil
}

// authenticate returns the principal of an API key, whose tenant and role are
// the only ones the caller may name.
func authenticate(ctx context.Context, pool *pgxpool.Pool, token, named, namedRole string) (Principal, error) {
	id, secret, err := parseKey(token)
	if err != nil {
		return Principal{}, err
	}
	var (
		p      Principal
		tenant string
		role   string
		perms  []string
		sum    []byte
		valid  bool
	)
	err = pool.QueryRow(ctx, "select tenant_id, tenant, name, role, permissions, sha256, valid from veho.authenticate_key($1)", id).
		Scan(&p.Tenant, &tenant, &p.Name, &role, &perms, &sum, &valid)
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, errBadKey
	}
	if err != nil {
		return Principal{}, fmt.Errorf("api: authenticate: %w", err)
	}
	given := sha256.Sum256(secret)
	if subtle.ConstantTimeCompare(given[:], sum) != 1 || !valid {
		return Principal{}, errBadKey
	}
	p.id = identity{kind: "api_key", subject: p.Name}
	p.Name = "key:" + p.Name
	p.TenantName = tenant
	r, ok := resolve(role, perms)
	if !ok || (named != "" && named != tenant) || (namedRole != "" && namedRole != role) {
		return Principal{Name: p.Name}, errNotEntitled
	}
	p.Role = r
	return p, nil
}

// resolve is the role name: a built-in one, or the tenant's own with its
// stored permissions (nil when the tenant has no such role).
func resolve(name string, stored []string) (authz.Role, bool) {
	if r, ok := authz.Builtin(name); ok {
		return r, true
	}
	if stored == nil {
		return authz.Role{}, false
	}
	return authz.Stored(name, stored), true
}

// grantees are the names a grant can give the principal a permission by.
func (p Principal) grantees() []string {
	out := []string{p.Name}
	for _, g := range p.Groups {
		out = append(out, "group:"+g)
	}
	for _, e := range p.Entitlements {
		out = append(out, "entitlement:"+e.String())
	}
	return out
}
