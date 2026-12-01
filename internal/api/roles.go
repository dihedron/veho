package api

import (
	"context"
	"uuid"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/internal/authz"
	"github.com/dihedron/veho/internal/engine"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// roles is RoleService (veho-authentication.md §3.4).
type roles struct {
	vehov1.UnimplementedRoleServiceServer
	s *Server
}

// ListPermissions implements RoleService: the catalogue.
func (rs roles) ListPermissions(context.Context, *vehov1.ListPermissionsRequest) (*vehov1.ListPermissionsResponse, error) {
	out := &vehov1.ListPermissionsResponse{}
	for _, e := range authz.Catalogue() {
		p := &vehov1.Permission{Entity: e.Entity, Action: e.Action}
		for _, s := range e.Scopes {
			p.Scopes = append(p.Scopes, s.String())
		}
		out.Permissions = append(out.Permissions, p)
	}
	return out, nil
}

func toRole(r engine.Role) *vehov1.Role {
	return &vehov1.Role{Name: r.Name, Permissions: authz.Stored(r.Name, r.Permissions).Strings(), CreatedAt: timestamppb.New(r.CreatedAt),
		UpdatedAt: timestamppb.New(r.UpdatedAt)}
}

func builtinRole(r authz.Role) *vehov1.Role {
	return &vehov1.Role{Name: r.Name, Permissions: r.Strings(), Builtin: true}
}

// ListRoles implements RoleService: the built-in roles of a tenant, then
// its own.
func (rs roles) ListRoles(ctx context.Context, _ *vehov1.ListRolesRequest) (*vehov1.ListRolesResponse, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	out := &vehov1.ListRolesResponse{}
	for _, n := range authz.TenantRoles() {
		r, _ := authz.Builtin(n)
		out.Roles = append(out.Roles, builtinRole(r))
	}
	own, err := rs.s.engine.ListRoles(ctx, t)
	if err != nil {
		return nil, err
	}
	for _, r := range own {
		out.Roles = append(out.Roles, toRole(r))
	}
	return out, nil
}

// GetRole implements RoleService.
func (rs roles) GetRole(ctx context.Context, r *vehov1.RoleName) (*vehov1.Role, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	if b, ok := authz.Builtin(r.GetName()); ok && b.Name != authz.PlatformAdmin {
		return builtinRole(b), nil
	}
	own, err := rs.s.engine.GetRole(ctx, t, r.GetName())
	if err != nil {
		return nil, err
	}
	return toRole(own), nil
}

// escalation refuses what the caller's role does not hold (§3.4).
var errEscalation = fail(pPermission, "a role may hold only what its author's role holds")

// CreateRole implements RoleService.
func (rs roles) CreateRole(ctx context.Context, r *vehov1.Role) (*vehov1.Role, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	author := principal(ctx).Role
	out, err := rs.s.engine.CreateRole(ctx, t, r.GetName(), r.GetPermissions(), func(nr authz.Role) error {
		if !author.Covers(nr) {
			return errEscalation
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return toRole(out), nil
}

// UpdateRole implements RoleService.
func (rs roles) UpdateRole(ctx context.Context, r *vehov1.Role) (*vehov1.Role, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	if _, ok := authz.Builtin(r.GetName()); ok {
		return nil, fail(pInvalid, "a built-in role cannot be changed")
	}
	author := principal(ctx).Role
	out, err := rs.s.engine.UpdateRole(ctx, t, r.GetName(), r.GetPermissions(), func(old, nr authz.Role) error {
		if !author.MayChange(old, nr) {
			return errEscalation
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return toRole(out), nil
}

// DeleteRole implements RoleService.
func (rs roles) DeleteRole(ctx context.Context, r *vehov1.RoleName) (*vehov1.Empty, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	if _, ok := authz.Builtin(r.GetName()); ok {
		return nil, fail(pInvalid, "a built-in role cannot be deleted")
	}
	author := principal(ctx).Role
	err = rs.s.engine.DeleteRole(ctx, t, r.GetName(), func(old authz.Role) error {
		if !author.Covers(old) {
			return errEscalation
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &vehov1.Empty{}, nil
}

// mayGive refuses to give a role, by an entitlement or a service account,
// that holds what the caller's own role does not (AU-18).
func (s *Server) mayGive(ctx context.Context, t *uuid.UUID, names ...string) error {
	author := principal(ctx).Role
	for _, n := range names {
		r, ok := authz.Builtin(n)
		if !ok {
			if t == nil {
				continue // the database refuses it
			}
			own, err := s.engine.GetRole(ctx, *t, n)
			if err != nil {
				return fail(pInvalid, "no role "+n+" in the tenant")
			}
			r = authz.Stored(n, own.Permissions)
		}
		if !author.Covers(r) {
			return errEscalation
		}
	}
	return nil
}
