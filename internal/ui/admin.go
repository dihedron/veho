package ui

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/internal/engine"
	"google.golang.org/protobuf/types/known/durationpb"
)

// The pages of a tenant's admin (webhooks, service accounts, entitlements,
// settings) and of the platform administrator (tenants, the platform's
// service accounts), veho-webui.md §2. Every action is an API call; the
// sensitive ones may ask for a step-up first.

// act calls fn as the session's person, then navigates to next; the API's
// refusal is shown in place.
func (s *Server) act(w http.ResponseWriter, r *http.Request, next string, fn func(ctx context.Context) error) {
	if err := r.ParseForm(); err != nil {
		s.message(w, r, http.StatusUnprocessableEntity, "Refused", "The form cannot be read.")
		return
	}
	if err := fn(call(r, current(r))); err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, next)
}

// once is a credential shown once (a webhook's secret, an API key), on a
// response that is never stored (no-store, as every response).
type once struct {
	What, Value, Back string
}

func (s *Server) showOnce(w http.ResponseWriter, r *http.Request, o once) {
	s.fragment(w, r, http.StatusOK, "once", o)
}

// --- webhooks

type webhooksPage struct {
	Webhooks []*vehov1.Webhook
	Events   []string
}

// webhooks is GET /ui/webhooks.
func (s *Server) webhooks(w http.ResponseWriter, r *http.Request) {
	list, err := vehov1.NewWebhookServiceClient(s.conn).ListWebhooks(call(r, current(r)), &vehov1.ListWebhooksRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Webhooks", "/ui/webhooks")
	p.Content = webhooksPage{Webhooks: list.GetWebhooks(), Events: engine.WebhookEvents}
	s.page(w, r, http.StatusOK, "webhooks", p)
}

// webhookCreate is POST /ui/webhooks: its secret, shown once.
func (s *Server) webhookCreate(w http.ResponseWriter, r *http.Request) {
	req := &vehov1.CreateWebhookRequest{Name: strings.TrimSpace(r.PostFormValue("name")), Url: strings.TrimSpace(r.PostFormValue("url")), Events: r.PostForm["events"]}
	c, err := vehov1.NewWebhookServiceClient(s.conn).CreateWebhook(call(r, current(r)), req)
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	s.showOnce(w, r, once{What: "The secret of webhook " + c.GetWebhook().GetName(), Value: c.GetSecret(), Back: "/ui/webhooks"})
}

type webhookPage struct {
	Webhook *vehov1.Webhook
	Events  []string
}

// webhook is GET /ui/webhooks/{name}.
func (s *Server) webhook(w http.ResponseWriter, r *http.Request) {
	wh, err := vehov1.NewWebhookServiceClient(s.conn).GetWebhook(call(r, current(r)), &vehov1.WebhookName{Name: r.PathValue("name")})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Webhook "+wh.GetName(), "/ui/webhooks")
	p.Content = webhookPage{Webhook: wh, Events: engine.WebhookEvents}
	s.page(w, r, http.StatusOK, "webhook", p)
}

// webhookAction is POST /ui/webhooks/{name}/{action}: events, enable,
// disable, rotate (the new secret shown once), test (its outcome in place)
// and delete.
func (s *Server) webhookAction(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	wc := vehov1.NewWebhookServiceClient(s.conn)
	back := "/ui/webhooks/" + url.PathEscape(name)
	switch r.PathValue("action") {
	case "events":
		s.act(w, r, back, func(ctx context.Context) error {
			_, err := wc.UpdateWebhook(ctx, &vehov1.UpdateWebhookRequest{Name: name, Events: r.PostForm["events"]})
			return err
		})
	case "enable", "disable":
		on := r.PathValue("action") == "enable"
		s.act(w, r, back, func(ctx context.Context) error {
			_, err := wc.UpdateWebhook(ctx, &vehov1.UpdateWebhookRequest{Name: name, Enabled: &on})
			return err
		})
	case "delete":
		s.act(w, r, "/ui/webhooks", func(ctx context.Context) error {
			_, err := wc.DeleteWebhook(ctx, &vehov1.WebhookName{Name: name})
			return err
		})
	case "rotate":
		sec, err := wc.RotateWebhookSecret(call(r, current(r)), &vehov1.WebhookName{Name: name})
		if err != nil {
			s.apiError(w, r, err)
			return
		}
		s.showOnce(w, r, once{What: "The new secret of webhook " + name, Value: sec.GetSecret(), Back: back})
	case "test":
		res, err := wc.TestWebhook(call(r, current(r)), &vehov1.WebhookName{Name: name})
		if err != nil {
			s.apiError(w, r, err)
			return
		}
		s.fragment(w, r, http.StatusOK, "webhook-test", res)
	default:
		http.NotFound(w, r)
	}
}

// --- service accounts and their keys

// accountRoles are the roles of a scope's service accounts.
func (s *Server) accountRoles(r *http.Request) []string {
	if current(r).tenant == platform {
		return []string{"platform-admin"}
	}
	return s.roleNames(r)
}

// platform is the platform administrators' scope, as WhoAmI names it.
const platform = "platform"

type accountsPage struct {
	Accounts []*vehov1.ServiceAccount
	Roles    []string
}

// accounts is GET /ui/accounts: the scope's service accounts.
func (s *Server) accounts(w http.ResponseWriter, r *http.Request) {
	list, err := vehov1.NewAdminServiceClient(s.conn).ListServiceAccounts(call(r, current(r)), &vehov1.ListServiceAccountsRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Service accounts", "/ui/accounts")
	p.Content = accountsPage{Accounts: list.GetServiceAccounts(), Roles: s.accountRoles(r)}
	s.page(w, r, http.StatusOK, "accounts", p)
}

// accountCreate is POST /ui/accounts.
func (s *Server) accountCreate(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	s.act(w, r, "/ui/accounts/"+url.PathEscape(name), func(ctx context.Context) error {
		_, err := vehov1.NewAdminServiceClient(s.conn).CreateServiceAccount(ctx, &vehov1.CreateServiceAccountRequest{Name: name, Role: r.PostForm.Get("role")})
		return err
	})
}

type accountPage struct {
	Account *vehov1.ServiceAccount
	Keys    []*vehov1.ApiKey
}

// account is GET /ui/accounts/{name}: the account and its keys.
func (s *Server) account(w http.ResponseWriter, r *http.Request) {
	ctx, name := call(r, current(r)), r.PathValue("name")
	ac := vehov1.NewAdminServiceClient(s.conn)
	a, err := ac.GetServiceAccount(ctx, &vehov1.ServiceAccountName{Name: name})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	keys, err := ac.ListKeys(ctx, &vehov1.ListKeysRequest{ServiceAccount: name})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Service account "+name, "/ui/accounts")
	p.Content = accountPage{Account: a, Keys: keys.GetKeys()}
	s.page(w, r, http.StatusOK, "account", p)
}

// accountAction is POST /ui/accounts/{name}/{action}: key (a new key,
// shown once), disable, enable, delete.
func (s *Server) accountAction(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	ac := vehov1.NewAdminServiceClient(s.conn)
	back := "/ui/accounts/" + url.PathEscape(name)
	ref := &vehov1.ServiceAccountName{Name: name}
	switch r.PathValue("action") {
	case "key":
		var expires int64
		if d := strings.TrimSpace(r.PostFormValue("days")); d != "" {
			n, err := strconv.ParseInt(d, 10, 32)
			if err != nil || n <= 0 {
				s.message(w, r, http.StatusUnprocessableEntity, "Keys", "A key's lifetime is a number of days; empty is the default.")
				return
			}
			expires = n * int64(24*time.Hour/time.Second)
		}
		k, err := ac.CreateKey(call(r, current(r)), &vehov1.CreateKeyRequest{ServiceAccount: name, ExpiresIn: expires})
		if err != nil {
			s.apiError(w, r, err)
			return
		}
		s.showOnce(w, r, once{What: "The new key of " + name + " (" + k.GetId() + ")", Value: k.GetKey(), Back: back})
	case "disable":
		s.act(w, r, back, func(ctx context.Context) error { _, err := ac.DisableServiceAccount(ctx, ref); return err })
	case "enable":
		s.act(w, r, back, func(ctx context.Context) error { _, err := ac.EnableServiceAccount(ctx, ref); return err })
	case "delete":
		s.act(w, r, "/ui/accounts", func(ctx context.Context) error { _, err := ac.DeleteServiceAccount(ctx, ref); return err })
	default:
		http.NotFound(w, r)
	}
}

// keyRevoke is POST /ui/keys/{id}/revoke, back to its account.
func (s *Server) keyRevoke(w http.ResponseWriter, r *http.Request) {
	back := "/ui/accounts"
	if a := r.FormValue("account"); a != "" {
		back += "/" + url.PathEscape(a)
	}
	s.act(w, r, back, func(ctx context.Context) error {
		_, err := vehov1.NewAdminServiceClient(s.conn).RevokeKey(ctx, &vehov1.KeyID{Id: r.PathValue("id")})
		return err
	})
}

// --- entitlements and settings

type entitlementsPage struct {
	Entitlements []*vehov1.Entitlement
	Issuers      []string // the API's OIDC issuers and LDAP directories
	Roles        []string // the tenant's roles an entitlement may make available
}

// entitlements is GET /ui/entitlements: who may enter the tenant.
func (s *Server) entitlements(w http.ResponseWriter, r *http.Request) {
	ctx := call(r, current(r))
	list, err := vehov1.NewAdminServiceClient(s.conn).ListEntitlements(ctx, &vehov1.ListEntitlementsRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	ep := entitlementsPage{Entitlements: list.GetEntitlements(), Roles: s.roleNames(r)}
	for _, o := range s.o.OIDC {
		ep.Issuers = append(ep.Issuers, o.Issuer)
	}
	ep.Issuers = append(ep.Issuers, s.o.Directories...)
	p := s.frame(r, "Entitlements", "/ui/entitlements")
	p.Content = ep
	s.page(w, r, http.StatusOK, "entitlements", p)
}

// entitlementCreate is POST /ui/entitlements.
func (s *Server) entitlementCreate(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "/ui/entitlements", func(ctx context.Context) error {
		f := r.PostForm
		_, err := vehov1.NewAdminServiceClient(s.conn).CreateEntitlement(ctx, &vehov1.Entitlement{Kind: f.Get("kind"), Issuer: strings.TrimSpace(f.Get("issuer")),
			Subject: strings.TrimSpace(f.Get("subject")), Group: strings.TrimSpace(f.Get("group")), SubjectPattern: strings.TrimSpace(f.Get("subject_pattern")), Roles: f["role"]})
		return err
	})
}

// entitlementDelete is POST /ui/entitlements/{id}/delete.
func (s *Server) entitlementDelete(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "/ui/entitlements", func(ctx context.Context) error {
		_, err := vehov1.NewAdminServiceClient(s.conn).DeleteEntitlement(ctx, &vehov1.EntitlementID{Id: r.PathValue("id")})
		return err
	})
}

// settings is GET /ui/settings: the tenant's settings.
func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	st, err := vehov1.NewAdminServiceClient(s.conn).GetSettings(call(r, current(r)), &vehov1.GetSettingsRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Settings", "/ui/settings")
	p.Content = st
	s.page(w, r, http.StatusOK, "settings", p)
}

// settingsSave is POST /ui/settings.
func (s *Server) settingsSave(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "/ui/settings", func(ctx context.Context) error {
		_, err := vehov1.NewAdminServiceClient(s.conn).UpdateSettings(ctx, &vehov1.TenantSettings{InlinePolicies: r.PostForm.Get("inline_policies")})
		return err
	})
}

// --- the platform's tenants

// tenants is GET /ui/tenants: the platform administrator's.
func (s *Server) tenants(w http.ResponseWriter, r *http.Request) {
	list, err := vehov1.NewTenantServiceClient(s.conn).ListTenants(call(r, current(r)), &vehov1.ListTenantsRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Tenants", "/ui/tenants")
	p.Content = list.GetTenants()
	s.page(w, r, http.StatusOK, "tenants", p)
}

// tenantCreate is POST /ui/tenants.
func (s *Server) tenantCreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.message(w, r, http.StatusUnprocessableEntity, "Tenants", "The form cannot be read.")
		return
	}
	t, err := vehov1.NewTenantServiceClient(s.conn).CreateTenant(call(r, current(r)), &vehov1.CreateTenantRequest{Name: strings.TrimSpace(r.PostForm.Get("name"))})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, "/ui/tenants/"+url.PathEscape(t.GetId()))
}

// tenantShow is GET /ui/tenants/{id}: its state, quotas and settings.
func (s *Server) tenantShow(w http.ResponseWriter, r *http.Request) {
	t, err := vehov1.NewTenantServiceClient(s.conn).GetTenant(call(r, current(r)), &vehov1.TenantID{Id: r.PathValue("id")})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Tenant "+t.GetName(), "/ui/tenants")
	p.Content = t
	s.page(w, r, http.StatusOK, "tenant-admin", p)
}

// tenantUpdate is POST /ui/tenants/{id}: the state and the quotas; an
// empty field stays as it is.
func (s *Server) tenantUpdate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.message(w, r, http.StatusUnprocessableEntity, "Tenant", "The form cannot be read.")
		return
	}
	req, err := tenantUpdate(r.PathValue("id"), r.PostForm)
	if err != nil {
		s.message(w, r, http.StatusUnprocessableEntity, "Tenant", err.Error())
		return
	}
	if _, err := vehov1.NewTenantServiceClient(s.conn).UpdateTenant(call(r, current(r)), req); err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, "/ui/tenants/"+url.PathEscape(req.GetId()))
}

// tenantUpdate is the update the tenant's form f asks for.
func tenantUpdate(id string, f url.Values) (*vehov1.UpdateTenantRequest, error) {
	q := &vehov1.Quotas{}
	ints := map[string]*int32{"max_destinations": &q.MaxDestinations, "max_active_jobs": &q.MaxActiveJobs,
		"max_objects_per_job": &q.MaxObjectsPerJob, "max_transfers_per_job": &q.MaxTransfersPerJob}
	for k, to := range ints {
		if v := strings.TrimSpace(f.Get(k)); v != "" {
			n, err := strconv.ParseInt(v, 10, 32)
			if err != nil || n <= 0 {
				return nil, refusal(k + " is a positive whole number.")
			}
			*to = int32(n)
		}
	}
	if v := strings.TrimSpace(f.Get("max_object_size")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			return nil, refusal("max_object_size is a positive number of bytes.")
		}
		q.MaxObjectSize = n
	}
	for k, to := range map[string]**durationpb.Duration{"min_retry_initial": &q.MinRetryInitial, "max_retry_interval": &q.MaxRetryInterval} {
		if v := strings.TrimSpace(f.Get(k)); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				return nil, refusal(k + " is a duration, such as 2s or 1h.")
			}
			*to = durationpb.New(d)
		}
	}
	return &vehov1.UpdateTenantRequest{Id: id, State: f.Get("state"), Quotas: q}, nil
}
