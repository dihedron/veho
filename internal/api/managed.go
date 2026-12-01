package api

import (
	"context"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/internal/authz"
	"github.com/dihedron/veho/internal/engine"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// managed is ManagedAccessService (veho-authentication.md §9): an
// integrator owns its accesses, at the own scope; a tenant admin reaches
// them all.
type managed struct {
	vehov1.UnimplementedManagedAccessServiceServer
	s *Server
}

func toManaged(m engine.ManagedAccess) *vehov1.ManagedAccess {
	return &vehov1.ManagedAccess{ExternalRef: m.ExternalRef, Owner: m.Owner, TrustDomain: m.TrustDomain, Pattern: m.Pattern, Policy: m.Policy,
		Permissions: m.Permissions, Suspended: m.Suspended, EntitlementId: m.EntitlementID.String(), CreatedAt: timestamppb.New(m.CreatedAt),
		UpdatedAt: timestamppb.New(m.UpdatedAt)}
}

// owner is the owner that ref names, the caller by default; another's
// needs perm at the tenant scope, and is as missing as an unknown one
// otherwise (INV-4).
func owner(ctx context.Context, ref *vehov1.ManagedAccessRef, perm string) (string, error) {
	p := principal(ctx)
	if o := ref.GetOwner(); o != "" && o != p.Name {
		if p.scope(perm) != authz.Tenant {
			return "", engine.ErrNotFound
		}
		return o, nil
	}
	return p.Name, nil
}

// PutManagedAccess implements ManagedAccessService: the caller's own.
func (ms managed) PutManagedAccess(ctx context.Context, r *vehov1.PutManagedAccessRequest) (*vehov1.ManagedAccess, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	m, _, err := ms.s.engine.PutManagedAccess(ctx, t, principal(ctx).Name, engine.ManagedAccess{ExternalRef: r.GetExternalRef(),
		TrustDomain: r.GetTrustDomain(), Pattern: r.GetPattern(), Policy: r.GetPolicy(), Permissions: r.GetPermissions()})
	if err != nil {
		return nil, err
	}
	return toManaged(m), nil
}

// GetManagedAccess implements ManagedAccessService.
func (ms managed) GetManagedAccess(ctx context.Context, r *vehov1.ManagedAccessRef) (*vehov1.ManagedAccess, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	o, err := owner(ctx, r, "managedaccess.read")
	if err != nil {
		return nil, err
	}
	m, err := ms.s.engine.GetManagedAccess(ctx, t, o, r.GetExternalRef())
	if err != nil {
		return nil, err
	}
	return toManaged(m), nil
}

// ListManagedAccess implements ManagedAccessService.
func (ms managed) ListManagedAccess(ctx context.Context, _ *vehov1.ListManagedAccessRequest) (*vehov1.ListManagedAccessResponse, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	p := principal(ctx)
	var of *string
	if p.scope("managedaccess.list") != authz.Tenant {
		of = &p.Name
	}
	all, err := ms.s.engine.ListManagedAccess(ctx, t, of)
	if err != nil {
		return nil, err
	}
	out := &vehov1.ListManagedAccessResponse{}
	for _, m := range all {
		out.Accesses = append(out.Accesses, toManaged(m))
	}
	return out, nil
}

// DeleteManagedAccess implements ManagedAccessService.
func (ms managed) DeleteManagedAccess(ctx context.Context, r *vehov1.ManagedAccessRef) (*vehov1.Empty, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	o, err := owner(ctx, r, "managedaccess.delete")
	if err != nil {
		return nil, err
	}
	return &vehov1.Empty{}, ms.s.engine.DeleteManagedAccess(ctx, t, o, r.GetExternalRef())
}

// SuspendManagedAccess implements ManagedAccessService.
func (ms managed) SuspendManagedAccess(ctx context.Context, r *vehov1.ManagedAccessRef) (*vehov1.ManagedAccess, error) {
	return ms.suspend(ctx, r, true)
}

// ResumeManagedAccess implements ManagedAccessService.
func (ms managed) ResumeManagedAccess(ctx context.Context, r *vehov1.ManagedAccessRef) (*vehov1.ManagedAccess, error) {
	return ms.suspend(ctx, r, false)
}

func (ms managed) suspend(ctx context.Context, r *vehov1.ManagedAccessRef, suspend bool) (*vehov1.ManagedAccess, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	o, err := owner(ctx, r, "managedaccess.suspend")
	if err != nil {
		return nil, err
	}
	m, err := ms.s.engine.SuspendManagedAccess(ctx, t, o, r.GetExternalRef(), suspend)
	if err != nil {
		return nil, err
	}
	return toManaged(m), nil
}
