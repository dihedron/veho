package api

import (
	"context"
	"errors"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/internal/authz"
	"github.com/dihedron/veho/internal/engine"
	"github.com/dihedron/veho/internal/policy"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// policies is PolicyService (§5.1): the method's permission lets the caller
// in; its scope says on which policies (veho-authentication.md §3.2).
type policies struct {
	vehov1.UnimplementedPolicyServiceServer
	s *Server
}

// grantsFor are the grants that give an action at the granted scope.
var grantsFor = map[string][]string{
	"policy.list":   {engine.PermRead, engine.PermSubmit, engine.PermView, engine.PermManage},
	"policy.read":   {engine.PermRead, engine.PermSubmit, engine.PermView, engine.PermManage},
	"policy.create": {engine.PermManage},
	"policy.delete": {engine.PermManage},
	"policy.grant":  {engine.PermManage},
	"job.submit":    {engine.PermSubmit},
	"job.list":      {engine.PermView},
	"job.read":      {engine.PermView},
}

// allowed is true when the caller holds perm on the policy name: every
// policy at the tenant scope, those its grants reach at the granted one.
func (ps policies) allowed(ctx context.Context, name, perm string) (bool, error) {
	p := principal(ctx)
	switch p.scope(perm) {
	case authz.Tenant:
		return true, nil
	case authz.Granted:
		t, err := tenant(ctx)
		if err != nil {
			return false, err
		}
		return ps.s.engine.Permitted(ctx, t, name, p.grantees(), grantsFor[perm]...)
	}
	return false, nil
}

// need fails with NotFound, as a missing policy, unless allowed (INV-4).
func (ps policies) need(ctx context.Context, name, perm string) error {
	ok, err := ps.allowed(ctx, name, perm)
	if err != nil {
		return err
	}
	if !ok {
		if seen, _ := ps.allowed(ctx, name, "policy.read"); seen {
			return fail(pPermission, "not allowed on this policy")
		}
		return engine.ErrNotFound
	}
	return nil
}

func toPolicy(pv engine.PolicyVersion) (*vehov1.Policy, error) {
	st := &structpb.Struct{}
	if err := protojson.Unmarshal(pv.Spec, st); err != nil {
		return nil, err
	}
	return &vehov1.Policy{Name: pv.Name, Version: int32(pv.Version), Policy: st, CreatedAt: timestamppb.New(pv.CreatedAt)}, nil //nolint:gosec // small
}

func spec(st *structpb.Struct) ([]byte, error) {
	if st == nil {
		return nil, fail(pInvalid, "policy is required")
	}
	b, err := protojson.Marshal(st)
	if err != nil {
		return nil, fail(pInvalid, "policy: "+err.Error())
	}
	return b, nil
}

// CreatePolicy implements PolicyService: a new name needs policy.create at
// the tenant scope, a new version policy.create on the policy.
func (ps policies) CreatePolicy(ctx context.Context, r *vehov1.CreatePolicyRequest) (*vehov1.Policy, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	if principal(ctx).scope("policy.create") != authz.Tenant {
		if _, err := ps.s.engine.GetPolicy(ctx, t, r.GetName(), 0); err != nil {
			return nil, fail(pPermission, "a new policy needs policy.create at the tenant scope")
		}
		if err := ps.need(ctx, r.GetName(), "policy.create"); err != nil {
			return nil, err
		}
	}
	b, err := spec(r.GetPolicy())
	if err != nil {
		return nil, err
	}
	pv, err := ps.s.engine.CreatePolicy(ctx, t, r.GetName(), b)
	if err != nil {
		return nil, err
	}
	return toPolicy(pv)
}

// GetPolicy implements PolicyService.
func (ps policies) GetPolicy(ctx context.Context, r *vehov1.GetPolicyRequest) (*vehov1.Policy, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	if err := ps.need(ctx, r.GetName(), "policy.read"); err != nil {
		return nil, err
	}
	pv, err := ps.s.engine.GetPolicy(ctx, t, r.GetName(), int(r.GetVersion()))
	if err != nil {
		return nil, err
	}
	return toPolicy(pv)
}

// ListPolicies implements PolicyService: the policies the caller sees.
func (ps policies) ListPolicies(ctx context.Context, _ *vehov1.ListPoliciesRequest) (*vehov1.ListPoliciesResponse, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	all, err := ps.s.engine.ListPolicies(ctx, t)
	if err != nil {
		return nil, err
	}
	out := &vehov1.ListPoliciesResponse{}
	for _, pv := range all {
		if ok, err := ps.allowed(ctx, pv.Name, "policy.list"); err != nil {
			return nil, err
		} else if !ok {
			continue
		}
		p, err := toPolicy(pv)
		if err != nil {
			return nil, err
		}
		out.Policies = append(out.Policies, p)
	}
	return out, nil
}

// DeletePolicy implements PolicyService.
func (ps policies) DeletePolicy(ctx context.Context, r *vehov1.PolicyName) (*vehov1.Empty, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	if err := ps.need(ctx, r.GetName(), "policy.delete"); err != nil {
		return nil, err
	}
	return &vehov1.Empty{}, ps.s.engine.DeletePolicy(ctx, t, r.GetName())
}

// ValidatePolicy implements PolicyService.
func (ps policies) ValidatePolicy(ctx context.Context, r *vehov1.ValidatePolicyRequest) (*vehov1.ValidatePolicyResponse, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	b, err := spec(r.GetPolicy())
	if err != nil {
		return nil, err
	}
	err = ps.s.engine.ValidatePolicy(ctx, t, b)
	if pe, ok := errors.AsType[*policy.Error](err); ok {
		return &vehov1.ValidatePolicyResponse{Code: pe.Code, Message: pe.Message}, nil
	}
	if err != nil {
		return nil, err
	}
	return &vehov1.ValidatePolicyResponse{Valid: true}, nil
}

// GetGrants implements PolicyService.
func (ps policies) GetGrants(ctx context.Context, r *vehov1.PolicyName) (*vehov1.Grants, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	if err := ps.need(ctx, r.GetName(), "policy.grant"); err != nil {
		return nil, err
	}
	gs, err := ps.s.engine.Grants(ctx, t, r.GetName())
	if err != nil {
		return nil, err
	}
	out := &vehov1.Grants{Name: r.GetName()}
	for _, g := range gs {
		out.Grants = append(out.Grants, &vehov1.Grant{Grantee: g.Grantee, Permission: g.Permission, Managed: g.Managed})
	}
	return out, nil
}

// SetGrants implements PolicyService.
func (ps policies) SetGrants(ctx context.Context, r *vehov1.SetGrantsRequest) (*vehov1.Grants, error) {
	t, err := tenant(ctx)
	if err != nil {
		return nil, err
	}
	if err := ps.need(ctx, r.GetName(), "policy.grant"); err != nil {
		return nil, err
	}
	gs := make([]engine.Grant, len(r.GetGrants()))
	for i, g := range r.GetGrants() {
		if g.GetPermission() == engine.PermSubmitInline {
			return nil, fail(pInvalid, "submit_inline is a grant of the tenant, not of a policy")
		}
		gs[i] = engine.Grant{Grantee: g.GetGrantee(), Permission: g.GetPermission()}
	}
	if err := ps.s.engine.SetGrants(ctx, t, r.GetName(), gs); err != nil {
		return nil, err
	}
	return ps.GetGrants(ctx, &vehov1.PolicyName{Name: r.GetName()})
}

// mayInline enforces the tenant's inline_policies (§5.1).
func (ps policies) mayInline(ctx context.Context) error {
	t, err := tenant(ctx)
	if err != nil {
		return err
	}
	mode, err := ps.s.engine.InlinePolicies(ctx, t)
	if err != nil {
		return err
	}
	p := principal(ctx)
	switch mode {
	case engine.InlineAll:
		return nil
	case engine.InlineGranted:
		if p.scope("job.submit") == authz.Tenant {
			return nil
		}
		if ok, err := ps.s.engine.Permitted(ctx, t, "", p.grantees(), engine.PermSubmitInline); err != nil || ok {
			return err
		}
	}
	return fail(pInlineRefused, "the tenant does not accept this principal's inline policies")
}
