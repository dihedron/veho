package api

import (
	"context"
	"fmt"
	"slices"
	"sort"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/jackc/pgx/v5"
)

// authService is AuthService: how a client signs in.
type authService struct {
	vehov1.UnimplementedAuthServiceServer
	s *Server
}

// GetConfig implements AuthService: the issuers that offer the CLI's login,
// by name. Public, so it says nothing that is not in the issuers' own
// discovery documents.
func (a authService) GetConfig(context.Context, *vehov1.GetConfigRequest) (*vehov1.AuthConfig, error) {
	out := &vehov1.AuthConfig{Mode: a.s.mode}
	if a.s.development() {
		out.PasswordIssuers = []string{localIssuer}
	}
	for name := range a.s.dirs {
		out.PasswordIssuers = append(out.PasswordIssuers, name)
	}
	slices.Sort(out.PasswordIssuers)
	if a.s.ids == nil {
		return out, nil
	}
	for _, i := range a.s.ids.oidc {
		if c := i.conf; c.CLIClientID != "" {
			out.Issuers = append(out.Issuers, &vehov1.AuthIssuer{Name: c.Name, Issuer: c.Issuer, CliClientId: c.CLIClientID, Scopes: slices.Clone(c.Scopes)})
		}
	}
	sort.Slice(out.Issuers, func(i, j int) bool { return out.Issuers[i].GetName() < out.Issuers[j].GetName() })
	return out, nil
}

// identityService is IdentityService: who calls.
type identityService struct {
	vehov1.UnimplementedIdentityServiceServer
	s *Server
}

// WhoAmI implements IdentityService: the roles available to an OIDC
// identity in every tenant, to an API key or a SPIFFE identity in the
// tenant of the call; and the active role's permissions when the call named
// a tenant.
func (is identityService) WhoAmI(ctx context.Context, _ *vehov1.WhoAmIRequest) (*vehov1.Identity, error) {
	p := principal(ctx)
	out := &vehov1.Identity{Name: p.Name, Kind: p.id.kind, Issuer: p.id.issuer, Subject: p.id.subject, Groups: p.id.groups}
	if p.TenantName != "" {
		out.Role, out.Permissions = p.Role.Name, p.Role.Strings()
	}
	switch p.id.kind {
	case "api_key":
		out.Tenants = []*vehov1.TenantRole{{Tenant: p.TenantName, Roles: []string{p.Role.Name}}}
		return out, nil
	case "oidc", "local", "ldap":
	default: // SPIFFE: its patterns are matched in the tenant it named only
		es, err := entitlementsFor(ctx, is.s.api, p.id, p.TenantName)
		if err != nil {
			return nil, err
		}
		var all [][]string
		for _, e := range es {
			all = append(all, e.Roles)
		}
		out.Tenants = []*vehov1.TenantRole{{Tenant: p.TenantName, Roles: union(all...)}}
		return out, nil
	}
	rows, err := is.s.api.Query(ctx, "select tenant, roles from veho.entitlements_of($1, $2, $3, $4)", p.id.kind, p.id.issuer, p.id.subject, p.id.groups)
	if err != nil {
		return nil, fmt.Errorf("api: whoami: %w", err)
	}
	type entitlement struct {
		Tenant string
		Roles  []string
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[entitlement])
	if err != nil {
		return nil, fmt.Errorf("api: whoami: %w", err)
	}
	for _, e := range all { // ordered by tenant
		if n := len(out.Tenants); n > 0 && out.Tenants[n-1].GetTenant() == e.Tenant {
			out.Tenants[n-1].Roles = union(out.Tenants[n-1].GetRoles(), e.Roles)
			continue
		}
		out.Tenants = append(out.Tenants, &vehov1.TenantRole{Tenant: e.Tenant, Roles: union(e.Roles)})
	}
	return out, nil
}

// union is the sorted names of all, each once.
func union(all ...[]string) []string {
	var out []string
	for _, a := range all {
		out = append(out, a...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
