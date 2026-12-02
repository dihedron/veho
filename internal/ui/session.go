package ui

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/internal/audit"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/metadata"
)

// session is a signed-in person's session, for one request.
type session struct {
	hash     []byte
	issuer   string
	identity string
	tenant   string
	role     string
	csrf     string
	tokens   tokens
}

type sessionKey struct{}

func current(r *http.Request) *session {
	s, _ := r.Context().Value(sessionKey{}).(*session)
	return s
}

func hash(cookie string) []byte {
	h := sha256.Sum256([]byte(cookie))
	return h[:]
}

// csrfToken is the session's CSRF token, derived from its cookie: nothing
// to store, and the token reveals nothing of the cookie.
func csrfToken(cookie string) string {
	m := hmac.New(sha256.New, []byte(cookie))
	m.Write([]byte("veho-ui-csrf/v1"))
	return hex.EncodeToString(m.Sum(nil))
}

// sameOrigin: the request comes from the UI's own pages.
func (s *Server) sameOrigin(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") == "same-origin" {
		return true
	}
	o := r.Header.Get("Origin")
	return o != "" && o == s.o.Config.ExternalOrigin
}

// toLogin sends the browser to the login page, back here afterwards: a
// navigation is redirected, an htmx request answers HX-Redirect.
func toLogin(w http.ResponseWriter, r *http.Request) {
	next := "/ui/"
	if r.Method == http.MethodGet {
		next = destination(r.URL.RequestURI())
	}
	target := "/ui/login?next=" + url.QueryEscape(next)
	if r.Header.Get("HX-Request") != "" {
		w.Header().Set("HX-Redirect", target)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther) //nolint:gosec // G710: /ui/login, with a destination()
}

// errEnded: the session ended (a refused refresh).
var errEnded = errors.New("the session ended")

// errIdPDown: the issuer cannot refresh the tokens now.
var errIdPDown = errors.New("the identity provider cannot be reached")

// refreshBefore is how long before its expiry an access token is refreshed.
const refreshBefore = 30 * time.Second

// authed requires a live session (veho-authentication.md §6.2): non-GET
// requests carry the CSRF token and come from the UI's pages, checked
// before the session is touched; the access token is refreshed near its
// expiry.
func (s *Server) authed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		c, err := r.Cookie(sessionCookie)
		if err != nil || c.Value == "" {
			toLogin(w, r)
			return
		}
		csrf := csrfToken(c.Value)
		if r.Method != http.MethodGet && r.Method != http.MethodHead && (!equal(r.Header.Get("X-CSRF-Token"), csrf) || !s.sameOrigin(r)) {
			slog.InfoContext(ctx, "ui: request refused: CSRF", "method", r.Method, "path", r.URL.Path, "remote", clientIP(r))
			http.Error(w, "The request was refused: reload the page and try again.", http.StatusForbidden)
			return
		}
		h := hash(c.Value)
		ss := s.o.Config.Session
		sess := &session{hash: h, csrf: csrf}
		var tenant, role *string
		var sealed, dek []byte
		var kekVersion int
		err = s.pool.QueryRow(ctx, "select issuer, identity, tenant, role, tokens, wrapped_dek, kek_version from veho.ui_session_use($1, $2, $3)",
			h, ss.Idle, ss.Absolute).Scan(&sess.issuer, &sess.identity, &tenant, &role, &sealed, &dek, &kekVersion)
		if errors.Is(err, pgx.ErrNoRows) {
			setCookie(w, sessionCookie, "", -1, http.SameSiteStrictMode)
			toLogin(w, r)
			return
		}
		if err == nil {
			sess.tokens, err = s.open(ctx, h, sealed, dek, kekVersion)
		}
		if err != nil {
			slog.ErrorContext(ctx, "ui: read the session", "error", err)
			s.message(w, r, http.StatusServiceUnavailable, "Unavailable", "The session cannot be read. Try again later.")
			return
		}
		if tenant != nil {
			sess.tenant = *tenant
		}
		if role != nil {
			sess.role = *role
		}
		if time.Until(sess.tokens.Expiry) < refreshBefore {
			switch t, err := s.refresh(ctx, sess); {
			case err == nil:
				sess.tokens = t
			case errors.Is(err, errEnded):
				s.o.Audit.Emit(ctx, audit.Event{Action: "UI_SESSION_ENDED", Outcome: audit.Success, Principal: sess.identity, ResourceType: "session",
					Details: map[string]string{"reason": "refresh refused"}})
				setCookie(w, sessionCookie, "", -1, http.SameSiteStrictMode)
				toLogin(w, r)
				return
			case time.Now().Before(sess.tokens.Expiry):
				slog.WarnContext(ctx, "ui: refresh failed, the access token still valid", "error", err)
			default:
				slog.WarnContext(ctx, "ui: refresh failed", "error", err)
				s.message(w, r, http.StatusServiceUnavailable, "Unavailable", "The identity provider is unavailable. Try again later.")
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, sessionKey{}, sess)))
	})
}

// refresh renews the session's tokens under its row's lock (5 s): another
// node may have renewed them meanwhile, and a refresh token may rotate. A
// refused refresh ends the session; an unreachable issuer does not.
func (s *Server) refresh(ctx context.Context, sess *session) (tokens, error) {
	is, ok := s.issuers[sess.issuer]
	if !ok {
		return tokens{}, errEnded // the issuer left the configuration
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return tokens{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "set local lock_timeout = '5s'"); err != nil {
		return tokens{}, err
	}
	var sealed, dek []byte
	var kekVersion int
	if err := tx.QueryRow(ctx, "select tokens, wrapped_dek, kek_version from veho.ui_session_lock($1)", sess.hash).Scan(&sealed, &dek, &kekVersion); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return tokens{}, errEnded
		}
		return tokens{}, err
	}
	t, err := s.open(ctx, sess.hash, sealed, dek, kekVersion)
	if err != nil {
		return tokens{}, err
	}
	if time.Until(t.Expiry) >= refreshBefore { // another node did
		return t, nil
	}
	if t.Refresh == "" {
		return tokens{}, errEnded
	}
	p, err := is.discover()
	if err != nil {
		return tokens{}, fmt.Errorf("%w: %w", errIdPDown, err)
	}
	nt, err := is.oauth(p).TokenSource(is.with(ctx), &oauth2.Token{RefreshToken: t.Refresh, Expiry: time.Unix(1, 0)}).Token()
	var re *oauth2.RetrieveError
	switch {
	case errors.As(err, &re) && re.ErrorCode == "invalid_grant":
		if _, err := tx.Exec(ctx, "select veho.ui_session_end($1, null)", sess.hash); err != nil {
			return tokens{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return tokens{}, err
		}
		return tokens{}, errEnded
	case err != nil:
		return tokens{}, fmt.Errorf("%w: %w", errIdPDown, err)
	}
	t.Access, t.Expiry = nt.AccessToken, nt.Expiry
	if nt.RefreshToken != "" {
		t.Refresh = nt.RefreshToken
	}
	if id, ok := nt.Extra("id_token").(string); ok && id != "" {
		t.ID = id
	}
	sealed, dek, kekVersion, err = s.seal(ctx, sess.hash, t)
	if err != nil {
		return tokens{}, err
	}
	if _, err := tx.Exec(ctx, "select veho.ui_session_tokens($1, $2, $3, $4)", sess.hash, sealed, dek, kekVersion); err != nil {
		return tokens{}, err
	}
	return t, tx.Commit(ctx)
}

// call is ctx for a call of the API in process as the session's person, in
// its tenant and role, from the browser's address.
func call(r *http.Request, sess *session) context.Context {
	md := metadata.Pairs("authorization", "Bearer "+sess.tokens.Access, "x-forwarded-for", clientIP(r), "x-request-id", requestID(r.Context()))
	if sess.tenant != "" {
		md.Set("x-veho-tenant", sess.tenant)
	}
	if sess.role != "" {
		md.Set("x-veho-role", sess.role)
	}
	return metadata.NewOutgoingContext(r.Context(), md)
}

func (s *Server) setTenant(ctx context.Context, h []byte, c choice) error {
	_, err := s.pool.Exec(ctx, "select veho.ui_session_tenant($1, $2, $3)", h, c.Tenant, c.Role)
	return err
}

// choice is a tenant and a role in it, as the person picks them (§4).
type choice struct{ Tenant, Role string }

// Value is the choice in a form: names of tenants and roles have no /.
func (c choice) Value() string { return c.Tenant + "/" + c.Role }

// choices are the tenants and roles that who may choose, in order.
func choices(who *vehov1.Identity) []choice {
	var out []choice
	for _, t := range who.GetTenants() {
		for _, r := range t.GetRoles() {
			out = append(out, choice{t.GetTenant(), r})
		}
	}
	return out
}

// role is the person's active role and its permissions, as the API says,
// and how many tenants and roles the person may choose; empty when the API
// cannot say.
func (s *Server) role(r *http.Request) (string, []string, int) {
	sess := current(r)
	who, err := vehov1.NewIdentityServiceClient(s.conn).WhoAmI(call(r, sess), &vehov1.WhoAmIRequest{})
	if err != nil {
		return "", nil, 0
	}
	return who.GetRole(), who.GetPermissions(), len(choices(who))
}

// navIcon is each page's icon in the navigation (a symbol of the layout's
// sprite) and its group, which the sidebar separates.
var navIcon = map[string]struct{ icon, group string }{
	"/ui/": {"dashboard", "work"}, "/ui/jobs": {"jobs", "work"},
	"/ui/policies": {"policies", "configure"}, "/ui/endpoints": {"endpoints", "configure"}, "/ui/secrets": {"secrets", "configure"},
	"/ui/webhooks": {"webhooks", "configure"},
	"/ui/accounts": {"accounts", "access"}, "/ui/entitlements": {"entitlements", "access"}, "/ui/roles": {"roles", "access"},
	"/ui/settings": {"settings", "access"}, "/ui/tenants": {"tenants", "work"}, "/ui/sessions": {"sessions", "account"},
	"/ui/localusers": {"localusers", "access"},
}

// navPerm is the permission that shows an administration page in the
// navigation.
var navPerm = map[string]string{"/ui/secrets": "secret.list", "/ui/webhooks": "webhook.list", "/ui/accounts": "serviceaccount.list",
	"/ui/entitlements": "entitlement.list", "/ui/roles": "role.list", "/ui/settings": "settings.read"}

// frame is the layout's data for a signed-in page: the person's role in
// the session's tenant as the API says, the navigation.
func (s *Server) frame(r *http.Request, title, path string) Page {
	sess := current(r)
	p := Page{Title: title, CSRF: sess.csrf, User: cmp.Or(sess.tokens.User, displayName(sess.tokens.ID, sess.identity)), Identity: sess.identity, Tenant: sess.tenant,
		Local: sess.issuer == localIssuer}
	p.Role, p.Perms, p.Choices = s.role(r)
	var nav []NavItem
	switch {
	case sess.tenant == platform:
		nav = []NavItem{{Path: "/ui/tenants", Label: "Tenants"}, {Path: "/ui/accounts", Label: "Service accounts"}}
		if s.o.Development {
			nav = append(nav, NavItem{Path: "/ui/localusers", Label: "Local users"})
		}
	case sess.tenant != "":
		nav = []NavItem{{Path: "/ui/", Label: "Dashboard"}, {Path: "/ui/jobs", Label: "Jobs"}, {Path: "/ui/policies", Label: "Policies"}, {Path: "/ui/endpoints", Label: "Endpoints"}}
		for _, n := range []NavItem{{Path: "/ui/secrets", Label: "Secrets"}, {Path: "/ui/webhooks", Label: "Webhooks"},
			{Path: "/ui/accounts", Label: "Service accounts"}, {Path: "/ui/entitlements", Label: "Entitlements"}, {Path: "/ui/roles", Label: "Roles"}, {Path: "/ui/settings", Label: "Settings"}} {
			if p.Can(navPerm[n.Path]) {
				nav = append(nav, n)
			}
		}
	}
	nav = append(nav, NavItem{Path: "/ui/sessions", Label: "Sessions"})
	for _, n := range nav {
		n.Current = n.Path == path
		n.Icon, n.Group = navIcon[n.Path].icon, navIcon[n.Path].group
		p.Nav = append(p.Nav, n)
	}
	return p
}

// tenantPage is GET /ui/tenant: the tenants the person may enter; none is
// preselected among several (AU-1).
func (s *Server) tenantPage(w http.ResponseWriter, r *http.Request) {
	sess := current(r)
	noTenant := *sess
	noTenant.tenant = ""
	who, err := vehov1.NewIdentityServiceClient(s.conn).WhoAmI(call(r, &noTenant), &vehov1.WhoAmIRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Tenant", "")
	p.Content = map[string]any{"Choices": choices(who), "Current": choice{sess.tenant, sess.role}, "Next": destination(r.URL.Query().Get("next"))}
	s.page(w, r, http.StatusOK, "tenant", p)
}

// tenantPick is POST /ui/tenant: one of the person's tenants and roles.
func (s *Server) tenantPick(w http.ResponseWriter, r *http.Request) {
	sess := current(r)
	picked := r.PostFormValue("choice")
	noTenant := *sess
	noTenant.tenant = ""
	who, err := vehov1.NewIdentityServiceClient(s.conn).WhoAmI(call(r, &noTenant), &vehov1.WhoAmIRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	i := slices.IndexFunc(choices(who), func(c choice) bool { return c.Value() == picked })
	if i < 0 {
		s.message(w, r, http.StatusForbidden, "Tenant", "You may not enter that tenant with that role.")
		return
	}
	if err := s.setTenant(r.Context(), sess.hash, choices(who)[i]); err != nil {
		slog.ErrorContext(r.Context(), "ui: set the tenant", "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "Tenant", "The tenant cannot be changed now. Try again later.")
		return
	}
	go2(w, r, destination(r.PostFormValue("next")))
}

// go2 navigates after an action: HX-Redirect for htmx, else 303.
func go2(w http.ResponseWriter, r *http.Request, target string) {
	if r.Header.Get("HX-Request") != "" {
		w.Header().Set("HX-Redirect", target)
		w.WriteHeader(http.StatusOK)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther) //nolint:gosec // G710: a destination() or the configured issuer's end-session URL
}

// logout is POST /ui/logout: the row deleted, the refresh token revoked
// (RFC 7009), then the issuer's end-session endpoint.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	ctx, sess := r.Context(), current(r)
	if _, err := s.pool.Exec(ctx, "select veho.ui_session_end($1, null)", sess.hash); err != nil {
		slog.ErrorContext(ctx, "ui: logout", "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "Sign out", "The session cannot be ended now. Try again.")
		return
	}
	setCookie(w, sessionCookie, "", -1, http.SameSiteStrictMode)
	if s.password(sess.issuer) {
		s.logoutLocal(r, sess)
	}
	s.o.Audit.Emit(ctx, audit.Event{Action: "UI_LOGOUT", Outcome: audit.Success, Principal: sess.identity, ResourceType: "session"})
	target := "/ui/login"
	if is, ok := s.issuers[sess.issuer]; ok {
		if _, err := is.discover(); err == nil {
			if sess.tokens.Refresh != "" && is.ends.Revocation != "" {
				is.revoke(ctx, sess.tokens.Refresh)
			}
			if is.ends.EndSession != "" {
				v := url.Values{"post_logout_redirect_uri": {s.o.Config.ExternalOrigin + "/ui/login"}, "client_id": {is.conf.ClientID}}
				if sess.tokens.ID != "" {
					v.Set("id_token_hint", sess.tokens.ID)
				}
				target = is.ends.EndSession + "?" + v.Encode()
			}
		}
	}
	go2(w, r, target)
}

// revoke revokes a refresh token; a failure is logged, the logout goes on.
func (i *issuer) revoke(ctx context.Context, token string) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	form := url.Values{"token": {token}, "token_type_hint": {"refresh_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.ends.Revocation, strings.NewReader(form.Encode()))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(i.conf.ClientID), url.QueryEscape(i.secret))
	resp, err := i.client.Do(req)
	if err != nil {
		slog.WarnContext(ctx, "ui: revoke the refresh token", "issuer", i.url, "error", err)
		return
	}
	_ = resp.Body.Close()
}

// sessionRow is a session on the sessions page.
type sessionRow struct {
	ID                string
	Identity, Tenant  string
	Remote, UserAgent string
	Created, LastSeen time.Time
	Current           bool
}

// sessionsList is the sessions page's content.
type sessionsList struct {
	All      bool // everyone's, for a platform administrator
	Sessions []sessionRow
}

// sessionsPage is GET /ui/sessions: the person's own sessions; a platform
// administrator's, everyone's (veho-webui.md §2).
func (s *Server) sessionsPage(w http.ResponseWriter, r *http.Request) {
	ctx, sess := r.Context(), current(r)
	ss := s.o.Config.Session
	p := s.frame(r, "Sessions", "/ui/sessions")
	all := p.Can("session.list") && sess.tenant == platform
	var of *string // everyone's for a platform administrator
	if !all {
		of = &sess.identity
	}
	rows, err := s.pool.Query(ctx, "select id_sha256, identity, coalesce(tenant, ''), remote, user_agent, created_at, last_seen_at from veho.ui_sessions_of($1, $2, $3)",
		of, ss.Idle, ss.Absolute)
	var list []sessionRow
	if err == nil {
		var id []byte
		var row sessionRow
		_, err = pgx.ForEachRow(rows, []any{&id, &row.Identity, &row.Tenant, &row.Remote, &row.UserAgent, &row.Created, &row.LastSeen}, func() error {
			row.ID, row.Current = hex.EncodeToString(id), hmac.Equal(id, sess.hash)
			list = append(list, row)
			return nil
		})
	}
	if err != nil {
		slog.ErrorContext(ctx, "ui: list the sessions", "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "Sessions", "The sessions cannot be listed now. Try again later.")
		return
	}
	p.Content = sessionsList{All: all, Sessions: list}
	s.page(w, r, http.StatusOK, "sessions", p)
}

// sessionEnd is POST /ui/sessions/{id}/end: one of the person's sessions.
func (s *Server) sessionEnd(w http.ResponseWriter, r *http.Request) {
	ctx, sess := r.Context(), current(r)
	id, err := hex.DecodeString(r.PathValue("id"))
	if err != nil || len(id) != sha256.Size {
		s.message(w, r, http.StatusNotFound, "Sessions", "There is no such session.")
		return
	}
	var of *string // any one for a platform administrator
	if _, perms, _ := s.role(r); !(Page{Perms: perms}).Can("session.delete") || sess.tenant != platform {
		of = &sess.identity
	}
	var ended bool
	if err := s.pool.QueryRow(ctx, "select veho.ui_session_end($1, $2)", id, of).Scan(&ended); err != nil {
		slog.ErrorContext(ctx, "ui: end a session", "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "Sessions", "The session cannot be ended now. Try again.")
		return
	}
	if !ended {
		s.message(w, r, http.StatusNotFound, "Sessions", "There is no such session.")
		return
	}
	reason := "ended by its person"
	if of == nil {
		reason = "ended by a platform administrator"
	}
	s.o.Audit.Emit(ctx, audit.Event{Action: "UI_SESSION_ENDED", Outcome: audit.Success, Principal: sess.identity, ResourceType: "session",
		Details: map[string]string{"reason": reason, "session": hex.EncodeToString(id[:4])}})
	if hmac.Equal(id, sess.hash) {
		setCookie(w, sessionCookie, "", -1, http.SameSiteStrictMode)
		go2(w, r, "/ui/login")
		return
	}
	go2(w, r, "/ui/sessions")
}

// displayName is the person's name for the header: the first of the ID
// token's name, preferred_username and email claims (the token was verified
// when the session stored it, encrypted), else the identity's name. It is
// personal data: shown to the person, never logged nor audited.
func displayName(idToken, identity string) string {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return identity
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return identity
	}
	var c struct {
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
		Email             string `json:"email"`
	}
	if json.Unmarshal(b, &c) != nil {
		return identity
	}
	for _, v := range []string{c.Name, c.PreferredUsername, c.Email} {
		if v = strings.TrimSpace(v); v != "" {
			if r := []rune(v); len(r) > 64 {
				v = string(r[:64]) + "…"
			}
			return v
		}
	}
	return identity
}
