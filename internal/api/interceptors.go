package api

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"github.com/dihedron/veho/internal/passauth"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/dihedron/veho/internal/audit"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

// permissions is the permission (entity.action, veho-authentication.md
// §3.2) each method needs, at some scope; the handler narrows the objects to
// that scope. A method missing here is refused, so that a new method cannot
// be served unprotected (T-36).
var permissions = map[string]string{
	"/veho.v1.JobService/CreateJob":     "job.submit",
	"/veho.v1.JobService/GetJob":        "job.read",
	"/veho.v1.JobService/ListTransfers": "job.read",
	"/veho.v1.JobService/ListObjects":   "job.read",
	"/veho.v1.JobService/ListJobs":      "job.list",
	"/veho.v1.JobService/CancelJob":     "job.cancel",
	"/veho.v1.JobService/RetryJob":      "job.retry",
	"/veho.v1.JobService/WatchJob":      "job.read",

	"/veho.v1.PolicyService/CreatePolicy":   "policy.create",
	"/veho.v1.PolicyService/GetPolicy":      "policy.read",
	"/veho.v1.PolicyService/ListPolicies":   "policy.list",
	"/veho.v1.PolicyService/DeletePolicy":   "policy.delete",
	"/veho.v1.PolicyService/ValidatePolicy": permInTenant,
	"/veho.v1.PolicyService/GetGrants":      "policy.grant",
	"/veho.v1.PolicyService/SetGrants":      "policy.grant",

	"/veho.v1.EndpointService/CreateEndpoint": "endpoint.create",
	"/veho.v1.EndpointService/GetEndpoint":    "endpoint.read",
	"/veho.v1.EndpointService/ListEndpoints":  "endpoint.list",
	"/veho.v1.EndpointService/UpdateEndpoint": "endpoint.update",
	"/veho.v1.EndpointService/DeleteEndpoint": "endpoint.delete",
	"/veho.v1.EndpointService/TestEndpoint":   "endpoint.test",

	"/veho.v1.EndpointService/CheckEndpoint":      "endpoint.test",
	"/veho.v1.EndpointService/ListEndpointChecks": "endpoint.test",
	"/veho.v1.EndpointService/GetEndpointCheck":   "endpoint.test",
	"/veho.v1.EndpointService/ListDrivers":        "endpoint.list",

	"/veho.v1.SecretService/PutSecret":    "secret.write",
	"/veho.v1.SecretService/GetSecret":    "secret.read",
	"/veho.v1.SecretService/ListSecrets":  "secret.list",
	"/veho.v1.SecretService/DeleteSecret": "secret.delete",

	"/veho.v1.WebhookService/CreateWebhook":       "webhook.create",
	"/veho.v1.WebhookService/GetWebhook":          "webhook.read",
	"/veho.v1.WebhookService/ListWebhooks":        "webhook.list",
	"/veho.v1.WebhookService/UpdateWebhook":       "webhook.update",
	"/veho.v1.WebhookService/RotateWebhookSecret": "webhook.rotate",
	"/veho.v1.WebhookService/DeleteWebhook":       "webhook.delete",
	"/veho.v1.WebhookService/TestWebhook":         "webhook.test",

	"/veho.v1.TenantService/CreateTenant": "tenant.create",
	"/veho.v1.TenantService/GetTenant":    "tenant.read",
	"/veho.v1.TenantService/ListTenants":  "tenant.list",
	"/veho.v1.TenantService/UpdateTenant": "tenant.update",

	"/veho.v1.AdminService/CreateServiceAccount":  "serviceaccount.create",
	"/veho.v1.AdminService/ListServiceAccounts":   "serviceaccount.list",
	"/veho.v1.AdminService/GetServiceAccount":     "serviceaccount.read",
	"/veho.v1.AdminService/DisableServiceAccount": "serviceaccount.update",
	"/veho.v1.AdminService/EnableServiceAccount":  "serviceaccount.update",
	"/veho.v1.AdminService/DeleteServiceAccount":  "serviceaccount.delete",
	"/veho.v1.AdminService/CreateKey":             "serviceaccount.key-create",
	"/veho.v1.AdminService/ListKeys":              "serviceaccount.key-list",
	"/veho.v1.AdminService/RevokeKey":             "serviceaccount.key-revoke",
	"/veho.v1.AdminService/CreateEntitlement":     "entitlement.create",
	"/veho.v1.AdminService/ListEntitlements":      "entitlement.list",
	"/veho.v1.AdminService/DeleteEntitlement":     "entitlement.delete",
	"/veho.v1.AdminService/GetSettings":           "settings.read",
	"/veho.v1.AdminService/UpdateSettings":        "settings.update",

	"/veho.v1.RoleService/ListPermissions": permIdentified,
	"/veho.v1.RoleService/ListRoles":       "role.list",
	"/veho.v1.RoleService/GetRole":         "role.read",
	"/veho.v1.RoleService/CreateRole":      "role.create",
	"/veho.v1.RoleService/UpdateRole":      "role.update",
	"/veho.v1.RoleService/DeleteRole":      "role.delete",

	"/veho.v1.ManagedAccessService/PutManagedAccess":     "managedaccess.put",
	"/veho.v1.ManagedAccessService/GetManagedAccess":     "managedaccess.read",
	"/veho.v1.ManagedAccessService/ListManagedAccess":    "managedaccess.list",
	"/veho.v1.ManagedAccessService/DeleteManagedAccess":  "managedaccess.delete",
	"/veho.v1.ManagedAccessService/SuspendManagedAccess": "managedaccess.suspend",
	"/veho.v1.ManagedAccessService/ResumeManagedAccess":  "managedaccess.suspend",

	"/veho.v1.IdentityService/WhoAmI": permIdentified,

	"/veho.v1.AuthService/ChangePassword": permIdentified,
	"/veho.v1.AuthService/Logout":         permIdentified,

	"/veho.v1.LocalUserService/CreateLocalUser":      "localuser.create",
	"/veho.v1.LocalUserService/ListLocalUsers":       "localuser.list",
	"/veho.v1.LocalUserService/SetLocalUserPassword": "localuser.update",
	"/veho.v1.LocalUserService/DisableLocalUser":     "localuser.update",
	"/veho.v1.LocalUserService/EnableLocalUser":      "localuser.update",
	"/veho.v1.LocalUserService/DeleteLocalUser":      "localuser.delete",
}

// mustChangeAllowed are the methods of a local user whose password was
// reset (veho-deployment-modes.md §4).
var mustChangeAllowed = map[string]bool{
	"/veho.v1.AuthService/ChangePassword": true, "/veho.v1.AuthService/Logout": true, "/veho.v1.IdentityService/WhoAmI": true,
}

// noTenant methods may be called by an OIDC identity that names no tenant.
var noTenant = map[string]bool{"/veho.v1.IdentityService/WhoAmI": true, "/veho.v1.RoleService/ListPermissions": true,
	"/veho.v1.AuthService/ChangePassword": true, "/veho.v1.AuthService/Logout": true}

type noTenantKey struct{}

// sensitive methods need a recent, strong enough login of an issuer with
// step_up (veho-authentication.md §5): those that change a tenant's
// configuration or access. Ending an access is not one, so that containment
// is never delayed.
var sensitive = map[string]bool{
	"/veho.v1.EndpointService/CreateEndpoint":     true,
	"/veho.v1.EndpointService/UpdateEndpoint":     true,
	"/veho.v1.EndpointService/DeleteEndpoint":     true,
	"/veho.v1.SecretService/PutSecret":            true,
	"/veho.v1.SecretService/DeleteSecret":         true,
	"/veho.v1.WebhookService/CreateWebhook":       true,
	"/veho.v1.WebhookService/UpdateWebhook":       true,
	"/veho.v1.WebhookService/RotateWebhookSecret": true,
	"/veho.v1.WebhookService/DeleteWebhook":       true,
	"/veho.v1.TenantService/CreateTenant":         true,
	"/veho.v1.TenantService/UpdateTenant":         true,
	"/veho.v1.AdminService/CreateServiceAccount":  true,
	"/veho.v1.AdminService/EnableServiceAccount":  true,
	"/veho.v1.AdminService/CreateKey":             true,
	"/veho.v1.AdminService/CreateEntitlement":     true,
	"/veho.v1.AdminService/UpdateSettings":        true,
	"/veho.v1.PolicyService/SetGrants":            true,
	"/veho.v1.RoleService/CreateRole":             true,
	"/veho.v1.RoleService/UpdateRole":             true,
	"/veho.v1.RoleService/DeleteRole":             true,
	// a put creates an entitlement and grants; a resume lifts a containment
	"/veho.v1.ManagedAccessService/PutManagedAccess":    true,
	"/veho.v1.ManagedAccessService/ResumeManagedAccess": true,
}

// steppedUp is false when p's issuer asks for step-up and p's login is not
// one of its acr_values, or older than its max_age (RFC 9470).
func steppedUp(p Principal, now time.Time) bool {
	su := p.id.stepUp
	if p.id.kind != "oidc" || su == nil {
		return true
	}
	at := p.id.authTime
	return slices.Contains(su.ACRValues, p.id.acr) && !at.IsZero() && !at.After(now.Add(tokenSkew)) && now.Sub(at) <= su.MaxAge
}

// public methods need no credential.
var public = map[string]bool{
	"/veho.v1.AuthService/GetConfig":     true,
	"/veho.v1.AuthService/PasswordLogin": true,
	"/grpc.health.v1.Health/Check":       true,
	"/grpc.health.v1.Health/Watch":       true,
	"/grpc.health.v1.Health/List":        true,
}

type requestIDKey struct{}
type checkKey struct{}

// peerChainMD carries a REST client's certificate chain from the gateway to
// the gRPC server, which believes it only from the in-process pipe (§4.4).
const peerChainMD = "x-veho-peer-chain"

// tenantMD and roleMD name the tenant and the role of a call
// (veho-authentication.md §4).
const (
	tenantMD = "x-veho-tenant"
	roleMD   = "x-veho-role"
)

// credential picks the caller's credential (§4.4): a client certificate,
// else the bearer token (an API key, a JWT-SVID or an OIDC token). It
// returns the check that turns it into a principal, which a stream runs
// again to re-authorise its caller.
func (s *Server) credential(ctx context.Context) (func(context.Context) (Principal, error), error) {
	tenant, role := first(ctx, tenantMD), first(ctx, roleMD)
	// a forwarded call authenticates by its bearer token: its certificate
	// is the peer node's (veho-forwarding.md §2.2)
	if chain := peerChain(ctx); len(chain) > 0 && s.ids.hasX509() && first(ctx, forwardedMD) == "" {
		return func(ctx context.Context) (Principal, error) {
			id, err := s.ids.svid(chain)
			if err != nil {
				return Principal{}, err
			}
			return entitle(ctx, s.api, id, tenant, role)
		}, nil
	}
	token, ok := strings.CutPrefix(first(ctx, "authorization"), "Bearer ")
	switch {
	case !ok:
		return nil, fail(pUnauthenticated, "a credential is required")
	case strings.HasPrefix(token, keyPrefix):
		return func(ctx context.Context) (Principal, error) { return authenticate(ctx, s.api, token, tenant, role) }, nil
	case strings.HasPrefix(token, passauth.TokenPrefix):
		return func(ctx context.Context) (Principal, error) { return s.passwordPrincipal(ctx, token, tenant, role) }, nil
	case s.ids == nil:
		return nil, fail(pUnauthenticated, "invalid credentials")
	}
	return func(ctx context.Context) (Principal, error) {
		id, err := s.ids.bearer(ctx, token)
		if err != nil {
			return Principal{}, err
		}
		return entitle(ctx, s.api, id, tenant, role)
	}, nil
}

// clientAddr is the client's address: the one a peer node forwarded the
// call for (veho-forwarding.md §2.4), the TCP peer's, or for REST the last
// X-Forwarded-For entry, which the gateway appends and only the pipe from
// it carries (§5.2).
func (s *Server) clientAddr(ctx context.Context) string {
	if addr, ok := s.forwardedFor(ctx); ok {
		return addr
	}
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return ""
	}
	if p.Addr.Network() == "bufconn" {
		md, _ := metadata.FromIncomingContext(ctx)
		if v := md.Get("x-forwarded-for"); len(v) > 0 {
			parts := strings.Split(v[len(v)-1], ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
		return "gateway"
	}
	host, _, err := net.SplitHostPort(p.Addr.String())
	if err != nil {
		return p.Addr.String()
	}
	return host
}

// peerChain is the client's certificate chain: the TLS connection's for a
// gRPC call, the gateway's metadata for a REST one.
func peerChain(ctx context.Context) []*x509.Certificate {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil
	}
	if p.Addr != nil && p.Addr.Network() == "bufconn" {
		var chain []*x509.Certificate
		for _, v := range strings.Split(first(ctx, peerChainMD), ",") {
			der, err := base64.StdEncoding.DecodeString(v)
			if err != nil {
				return nil
			}
			c, err := x509.ParseCertificate(der)
			if err != nil {
				return nil
			}
			chain = append(chain, c)
		}
		return chain
	}
	if info, ok := p.AuthInfo.(credentials.TLSInfo); ok {
		return info.State.PeerCertificates
	}
	return nil
}

func requestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// first is the first value of a metadata key.
func first(ctx context.Context, key string) string {
	md, _ := metadata.FromIncomingContext(ctx)
	if v := md.Get(key); len(v) > 0 {
		return v[0]
	}
	return ""
}

// admit runs the chain of §3 for a call of method: request ID,
// authentication, authorisation, audit context. It returns the context of
// the handler, or the error to return.
func (s *Server) admit(ctx context.Context, method string) (context.Context, error) {
	id := first(ctx, "x-request-id")
	if _, err := uuid.Parse(id); err != nil {
		id = uuid.New().String()
	}
	ctx = context.WithValue(ctx, requestIDKey{}, id)
	_ = grpc.SetHeader(ctx, metadata.Pairs("x-request-id", id))
	if public[method] {
		return ctx, nil
	}
	addr := s.clientAddr(ctx)
	if s.failures.Empty("ip:"+addr, s.failRate) {
		return nil, fail(pRateLimited, "too many refused credentials from this address")
	}
	if noTenant[method] {
		ctx = context.WithValue(ctx, noTenantKey{}, true)
	}
	check, err := s.credential(ctx)
	if err != nil {
		s.failures.Allow("ip:"+addr, s.failRate)
		s.refused.add(refusal{address: addr, kind: "none", reason: "no usable credential"})
		return nil, err
	}
	p, err := check(ctx)
	if err != nil {
		return nil, s.refuse(ctx, id, method, addr, p, err)
	}
	if p.mustChange && !mustChangeAllowed[method] {
		return nil, fail(pMustChange, "the password was reset: change it first (veho auth login)")
	}
	need, known := permissions[method]
	if !known || !p.may(need) {
		return nil, fail(pPermission, "not allowed")
	}
	if sensitive[method] && !steppedUp(p, time.Now()) {
		s.refused.add(refusal{address: addr, kind: "jwt", principal: p.Name, reason: "step_up_required"})
		slog.InfoContext(ctx, "api: step-up required", "method", method, "principal", p.Name, "acr", p.id.acr, "auth_age", time.Since(p.id.authTime).Round(time.Second).String())
		return nil, failStepUp(p.id.stepUp)
	}
	if p.Tenant != nil && !s.calls.Allow("t:"+p.Tenant.String(), s.tenantRate) {
		return nil, fail(pRateLimited, "the tenant's rate limit")
	}
	tenant := ""
	if p.Tenant != nil {
		tenant = p.Tenant.String()
	}
	if !s.calls.Allow("p:"+tenant+"/"+p.Name, s.principalRate) {
		return nil, fail(pRateLimited, "the principal's rate limit")
	}
	ctx = withPrincipal(ctx, p)
	ctx = context.WithValue(ctx, checkKey{}, check)
	ctx = audit.WithRequest(ctx, audit.Request{Principal: p.Name + "@" + tenant, Groups: p.Groups, Role: p.Role.Name, RequestID: id})
	return ctx, nil
}

// credentialKind names the credential that credential picked, for the audit.
func (s *Server) credentialKind(ctx context.Context) string {
	token, ok := strings.CutPrefix(first(ctx, "authorization"), "Bearer ")
	switch {
	case s.ids.hasX509() && len(peerChain(ctx)) > 0 && first(ctx, forwardedMD) == "":
		return "certificate"
	case ok && strings.HasPrefix(token, keyPrefix):
		return "api_key"
	case ok && strings.HasPrefix(token, passauth.TokenPrefix):
		return "password"
	}
	return "jwt"
}

// refuse is the answer to a credential that check refused: p has a name only
// when the identity was verified.
func (s *Server) refuse(ctx context.Context, id, method, addr string, p Principal, err error) error {
	var answer error
	switch {
	case errors.Is(err, errTenantRequired): // a mistake, not an attempt
		return fail(pTenantRequired, err.Error())
	case errors.Is(err, errRoleRequired):
		return fail(pRoleRequired, err.Error())
	case errors.Is(err, errNotEntitled):
		answer = fail(pNotEntitled, err.Error())
	case errors.Is(err, errBadKey):
		answer = fail(pUnauthenticated, "invalid credentials")
	default:
		slog.ErrorContext(ctx, "cannot authenticate", "request_id", id, "error", err)
		return fail(pUnavailable, "authentication is unavailable")
	}
	s.failures.Allow("ip:"+addr, s.failRate)
	s.refused.add(refusal{address: addr, kind: s.credentialKind(ctx), principal: p.Name, reason: err.Error()})
	slog.WarnContext(ctx, "authentication refused", "request_id", id, "method", method, "principal", p.Name, "reason", err.Error())
	return answer
}

func (s *Server) unary(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
	ctx, err := s.admit(ctx, info.FullMethod)
	if err != nil {
		return nil, err
	}
	resp, err := h(ctx, req)
	return resp, toStatus(ctx, err)
}

type stream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s stream) Context() context.Context { return s.ctx }

func (s *Server) stream(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
	ctx, err := s.admit(ss.Context(), info.FullMethod)
	if err != nil {
		return err
	}
	return toStatus(ctx, h(srv, stream{ServerStream: ss, ctx: ctx}))
}

// stillAllowed re-authenticates the caller of a job's stream (API-11): a key
// revoked, an entitlement deleted, or a role changed meanwhile, so that the
// caller no longer reaches the job, ends it.
func (s *Server) stillAllowed(ctx context.Context, t, job uuid.UUID) error {
	check, _ := ctx.Value(checkKey{}).(func(context.Context) (Principal, error))
	if check == nil {
		return fail(pUnauthenticated, "the credential is no longer valid")
	}
	p, err := check(ctx)
	if err != nil || !p.may("job.read") {
		return fail(pUnauthenticated, "the credential is no longer valid")
	}
	if _, err := s.reach(withPrincipal(ctx, p), t, job, "job.read"); err != nil {
		return fail(pUnauthenticated, "the credential no longer reaches this job")
	}
	return nil
}
