// Package ui serves veho's Web UI under /ui/ on the API's listener
// (.specs/veho-webui.md): pages rendered on the server with HTMX, people
// signed in with OIDC (veho-authentication.md §6), and every action a call
// of the API in process with the session's access token and tenant, so that
// authorisation, limits, validation and audit are the API's. Its patterns
// are ligo's (internal/server/ui, web), whose static files it vendors.
package ui

import (
	"bytes"
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/dihedron/veho/internal/audit"
	"github.com/dihedron/veho/internal/config"
	"github.com/dihedron/veho/internal/ratelimit"
	"github.com/dihedron/veho/internal/secrets"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

//go:embed web
var webFS embed.FS

// Options configure a Server.
type Options struct {
	Config config.UI
	// OIDC is api.oidc: the UI's issuers name some of them.
	OIDC []config.OIDC
	// Conn reaches the API in process (api.Server.Conn).
	Conn *grpc.ClientConn
	// Pool is veho_api's, for the sessions.
	Pool  *pgxpool.Pool
	KEK   secrets.KEK
	Audit audit.Auditor
	// Development offers local users' sign-in, and shows the development
	// mode's banner (veho-deployment-modes.md §3, §5).
	Development bool
	// Directories are api.ldap's names: each a sign-in by password.
	Directories []string
}

// Server is the Web UI.
type Server struct {
	o       Options
	conn    *grpc.ClientConn
	pool    *pgxpool.Pool
	issuers map[string]*issuer // by name
	names   []string           // the issuers' names, in the configuration's order
	pages   *pages
	logins  ratelimit.Limiter

	keyMu sync.Mutex
	key   []byte // the login cookie's key, once read (cookieKey)
}

// loginRate bounds the logins an address starts (veho-webui.md §5).
var loginRate = ratelimit.Rate{PerSecond: 0.5, Burst: 20}

// New prepares the UI: its templates, its issuers' clients (discovered now
// or, for an issuer that does not answer, at its first login).
func New(ctx context.Context, o Options) (*Server, error) {
	p, err := parse()
	if err != nil {
		return nil, fmt.Errorf("ui: templates: %w", err)
	}
	s := &Server{o: o, conn: o.Conn, pool: o.Pool, pages: p, issuers: map[string]*issuer{}}
	for _, c := range o.Config.Issuers {
		is, err := newIssuer(ctx, c, o.OIDC, o.Config.ExternalOrigin)
		if err != nil {
			return nil, err
		}
		s.issuers[c.Name] = is
		s.names = append(s.names, c.Name)
	}
	return s, nil
}

// Run prunes the sessions past their timeouts and keeps the cookie key
// under the active KEK, until ctx ends.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		ss := s.o.Config.Session
		var n int64
		if err := s.pool.QueryRow(ctx, "select veho.ui_sessions_prune($1, $2)", ss.Idle, ss.Absolute).Scan(&n); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "ui: cannot prune the sessions", "error", err)
		}
		if err := s.rewrapKey(ctx); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "ui: cannot re-wrap the cookie key", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Handler routes /ui/ behind the security headers.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFS, "web/static")
	files := http.StripPrefix("/ui/static/", http.FileServerFS(static))
	mux.HandleFunc("GET /ui/static/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") || strings.HasSuffix(r.URL.Path, "/VERSIONS") {
			http.NotFound(w, r) // no directory listings
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=3600")
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /ui/login", s.loginPage)
	mux.HandleFunc("GET /ui/login/{issuer}", s.loginStart)
	mux.HandleFunc("POST /ui/login/{issuer}", s.localLogin)
	mux.HandleFunc("GET /ui/callback/{issuer}", s.callback)
	mux.HandleFunc("POST /ui/backchannel-logout/{issuer}", s.backchannelLogout)
	signedIn := http.NewServeMux()
	signedIn.HandleFunc("GET /ui/{$}", s.home)
	signedIn.HandleFunc("GET /ui/jobs", s.jobs)
	signedIn.HandleFunc("GET /ui/jobs/{id}", s.job)
	signedIn.HandleFunc("GET /ui/jobs/{id}/live", s.jobLive)
	signedIn.HandleFunc("GET /ui/jobs/new", s.submitPage)
	signedIn.HandleFunc("POST /ui/jobs", s.submit)
	signedIn.HandleFunc("POST /ui/jobs/{id}/cancel", s.jobAction)
	signedIn.HandleFunc("POST /ui/jobs/{id}/retry", s.jobAction)
	signedIn.HandleFunc("POST /ui/policies/editor", s.editorPost)
	signedIn.HandleFunc("POST /ui/policies/editor/sync", s.editorPost)
	signedIn.HandleFunc("GET /ui/policies", s.policies)
	signedIn.HandleFunc("GET /ui/policies/new", s.policyEdit)
	signedIn.HandleFunc("POST /ui/policies", s.policyCreate)
	signedIn.HandleFunc("GET /ui/policies/{name}", s.policyShow)
	signedIn.HandleFunc("GET /ui/policies/{name}/edit", s.policyEdit)
	signedIn.HandleFunc("POST /ui/policies/{name}/grants", s.policyGrants)
	signedIn.HandleFunc("GET /ui/endpoints", s.endpoints)
	signedIn.HandleFunc("GET /ui/endpoints/new", s.endpointEdit)
	signedIn.HandleFunc("POST /ui/endpoints", s.endpointSave)
	signedIn.HandleFunc("GET /ui/endpoints/{name}", s.endpoint)
	signedIn.HandleFunc("GET /ui/endpoints/{name}/edit", s.endpointEdit)
	signedIn.HandleFunc("POST /ui/endpoints/{name}", s.endpointSave)
	signedIn.HandleFunc("POST /ui/endpoints/{name}/test", s.endpointTest)
	signedIn.HandleFunc("POST /ui/endpoints/{name}/check", s.endpointCheck)
	signedIn.HandleFunc("GET /ui/secrets", s.secretsPage)
	signedIn.HandleFunc("POST /ui/secrets", s.secretPut)
	signedIn.HandleFunc("POST /ui/secrets/{name}/delete", s.secretDelete)
	signedIn.HandleFunc("GET /ui/webhooks", s.webhooks)
	signedIn.HandleFunc("POST /ui/webhooks", s.webhookCreate)
	signedIn.HandleFunc("GET /ui/webhooks/{name}", s.webhook)
	signedIn.HandleFunc("POST /ui/webhooks/{name}/{action}", s.webhookAction)
	signedIn.HandleFunc("GET /ui/accounts", s.accounts)
	signedIn.HandleFunc("POST /ui/accounts", s.accountCreate)
	signedIn.HandleFunc("GET /ui/accounts/{name}", s.account)
	signedIn.HandleFunc("POST /ui/accounts/{name}/{action}", s.accountAction)
	signedIn.HandleFunc("POST /ui/keys/{id}/revoke", s.keyRevoke)
	signedIn.HandleFunc("GET /ui/entitlements", s.entitlements)
	signedIn.HandleFunc("POST /ui/entitlements", s.entitlementCreate)
	signedIn.HandleFunc("POST /ui/entitlements/{id}/delete", s.entitlementDelete)
	signedIn.HandleFunc("GET /ui/roles", s.roles)
	signedIn.HandleFunc("GET /ui/roles/new", s.rolePage)
	signedIn.HandleFunc("POST /ui/roles", s.roleSave)
	signedIn.HandleFunc("GET /ui/roles/{name}", s.rolePage)
	signedIn.HandleFunc("POST /ui/roles/{name}", s.roleSave)
	signedIn.HandleFunc("POST /ui/roles/{name}/delete", s.roleDelete)
	signedIn.HandleFunc("GET /ui/settings", s.settings)
	signedIn.HandleFunc("POST /ui/settings", s.settingsSave)
	signedIn.HandleFunc("GET /ui/tenants", s.tenants)
	signedIn.HandleFunc("POST /ui/tenants", s.tenantCreate)
	signedIn.HandleFunc("GET /ui/tenants/{id}", s.tenantShow)
	signedIn.HandleFunc("POST /ui/tenants/{id}", s.tenantUpdate)
	signedIn.HandleFunc("GET /ui/tenant", s.tenantPage)
	signedIn.HandleFunc("POST /ui/tenant", s.tenantPick)
	signedIn.HandleFunc("POST /ui/logout", s.logout)
	signedIn.HandleFunc("GET /ui/password", s.passwordPage)
	signedIn.HandleFunc("POST /ui/password", s.passwordChange)
	signedIn.HandleFunc("GET /ui/localusers", s.localUsers)
	signedIn.HandleFunc("POST /ui/localusers", s.localUserCreate)
	signedIn.HandleFunc("POST /ui/localusers/reset", s.localUserAction)
	signedIn.HandleFunc("POST /ui/localusers/{name}/{action}", s.localUserAction)
	signedIn.HandleFunc("GET /ui/sessions", s.sessionsPage)
	signedIn.HandleFunc("POST /ui/sessions/{id}/end", s.sessionEnd)
	mux.Handle("/ui/", s.authed(signedIn))
	mux.HandleFunc("/ui", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ui/", http.StatusSeeOther) })
	return s.secure(mux)
}

type (
	nonceKey     struct{}
	requestIDKey struct{}
)

func nonce(ctx context.Context) string {
	n, _ := ctx.Value(nonceKey{}).(string)
	return n
}

func requestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// csp is the Content-Security-Policy for nonce n (T-34): no inline
// script or style, no eval, no frames.
func csp(n string) string {
	return "default-src 'none'; script-src 'self' 'nonce-" + n + "'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; " +
		"form-action 'self'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types htmx"
}

// secure sets the security headers on every /ui/ response, with a fresh
// nonce, and refuses a bearer credential: /ui/ takes cookies only
// (veho-authentication.md §6.2).
func (s *Server) secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 16)
		_, _ = rand.Read(b) // never fails
		n := base64.StdEncoding.EncodeToString(b)
		h := w.Header()
		h.Set("Content-Security-Policy", csp(n))
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Cache-Control", "no-store")
		id := uuid.NewV7().String()
		h.Set("X-Request-Id", id)
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "the Web UI takes no Authorization header", http.StatusBadRequest)
			return
		}
		ctx := context.WithValue(audit.WithRequest(r.Context(), audit.Request{RequestID: id}), nonceKey{}, n)
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, requestIDKey{}, id)))
	})
}

// htmxConfig is the <meta name="htmx-config"> of every page.
var htmxConfig = func() string {
	b, _ := json.Marshal(map[string]any{"extensions": "hx-csp", "mode": "same-origin", "noSwap": []any{204, 304, "5xx"},
		"defaultTimeout": 90000, "includeIndicatorCSS": false, "history": true, "implicitInheritance": false})
	return string(b)
}()

// pages are the parsed templates: each page with the layout, and the
// fragments alone.
type pages struct {
	page     map[string]*template.Template
	fragment *template.Template
}

func funcs() template.FuncMap {
	return template.FuncMap{
		"nonce":      func() string { return "" },
		"theme":      func() string { return "" },
		"hxnonce":    func() template.HTMLAttr { return "" },
		"htmxConfig": func() string { return htmxConfig },
		"when":       when,
		"ts":         ts,
		"bytes":      size,
		"pct":        func(f float64) string { return strconv.FormatFloat(100*f, 'f', 0, 64) + "%" },
		"badge":      badge,
		"meter":      meter,
		"meterLabel": meterLabel,
		"rungLabels": func() []string { return []string{"none", "own", "granted", "tenant"} },
		"segments":   segments,
		"has":        slices.Contains[[]string],
		"list":       func(v ...string) []string { return v },
		"transferStates": func() []string {
			return []string{"PENDING", "COPYING", "VERIFYING", "SUCCEEDED", "FAILED", "CANCELLED"}
		},
	}
}

// bound gives the templates the response's nonce, and the person's theme;
// they write hx-nonce through hxnonce only.
func bound(n, theme string) template.FuncMap {
	return template.FuncMap{
		"nonce": func() string { return n },
		"theme": func() string { return theme },
		// n is our own base64 nonce, escaped; the attribute name is fixed
		"hxnonce": func() template.HTMLAttr { return template.HTMLAttr(`hx-nonce="` + template.HTMLEscapeString(n) + `"`) }, //nolint:gosec
	}
}

// when is a time in UTC, to the minute.
func when(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}

// ts is when of a timestamp, "" when it is unset.
func ts(t *timestamppb.Timestamp) string {
	if t == nil {
		return ""
	}
	return when(t.AsTime())
}

// size is n bytes for people: B, KiB, MiB, GiB, TiB.
func size(n int64) string {
	f, unit := float64(n), 0
	for f >= 1024 && unit < 4 {
		f /= 1024
		unit++
	}
	if unit == 0 {
		return strconv.FormatInt(n, 10) + " B"
	}
	return strconv.FormatFloat(f, 'f', 1, 64) + " " + []string{"", "KiB", "MiB", "GiB", "TiB"}[unit]
}

// badge is the badge class of a job's, a destination's or a transfer's
// state.
func badge(state string) string {
	switch state {
	case "SUCCEEDED":
		return "badge badge-success"
	case "FAILED":
		return "badge badge-danger"
	case "CANCELLED":
		return "badge badge-warning"
	case "RUNNING", "COPYING", "VERIFYING":
		return "badge badge-info"
	}
	return "badge"
}

// meter is a job's copies meter where only its counts are known (the
// lists): one segment per destination, the copied ones first; the others
// are not copied, without guessing why (a destination's own state is
// segments').
func meter(done, total int32) []string {
	out := make([]string, 0, total)
	for i := range total {
		if i < done {
			out = append(out, "done")
		} else {
			out = append(out, "wait")
		}
	}
	return out
}

// meterLabel names a meter's segments for assistive technology: how many
// destinations are in each state.
func meterLabel(segs []string) string {
	words := map[string]string{"done": "copied", "run": "copying", "fail": "failed", "wait": "not copied"}
	n := map[string]int{}
	for _, s := range segs {
		n[s]++
	}
	var parts []string
	for _, s := range []string{"done", "run", "fail", "wait"} {
		if n[s] > 0 {
			parts = append(parts, strconv.Itoa(n[s])+" "+words[s])
		}
	}
	dest := "destinations"
	if len(segs) == 1 {
		dest = "destination"
	}
	return strconv.Itoa(len(segs)) + " " + dest + ": " + strings.Join(parts, ", ")
}

// segments is the copies meter of a job whose destinations are known: one
// segment per destination, in its own state.
func segments(ds []*vehov1.Destination) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		switch d.GetState() {
		case "SUCCEEDED":
			out = append(out, "done")
		case "FAILED", "CANCELLED":
			out = append(out, "fail")
		case "RUNNING", "COPYING", "VERIFYING":
			out = append(out, "run")
		default:
			out = append(out, "wait")
		}
	}
	return out
}

func parse() (*pages, error) {
	p := &pages{page: map[string]*template.Template{}}
	base := template.New("ui").Funcs(funcs())
	fragments, err := fs.Glob(webFS, "web/templates/fragments/*.html")
	if err != nil {
		return nil, err
	}
	if len(fragments) > 0 {
		if base, err = base.ParseFS(webFS, fragments...); err != nil {
			return nil, err
		}
	}
	p.fragment = base
	names, err := fs.Glob(webFS, "web/templates/pages/*.html")
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		t, err := template.Must(base.Clone()).ParseFS(webFS, "web/templates/layout.html", name)
		if err != nil {
			return nil, err
		}
		p.page[strings.TrimSuffix(path.Base(name), ".html")] = t
	}
	return p, nil
}

// Page is the layout's data around a page's content.
type Page struct {
	Title    string
	CSRF     string
	User     string // the person's name for the header, signed in (displayName)
	Identity string // the identity's name, oidc:<issuer>#<sub>
	Tenant   string
	Role     string
	Perms    []string // the active role's permissions, entity.action:scope
	Choices  int      // how many tenants and roles the person may choose: the switcher shows with more than one
	Nav      []NavItem
	Redirect string // the destination of a page that navigates on (after a login)
	Content  any
	// Development shows the development mode's banner; Local, a session of
	// a local user, who changes its own password.
	Development bool
	Local       bool
}

// Can is true when the active role holds perm (entity.action) at some
// scope; the API decides on which objects.
func (p Page) Can(perm string) bool {
	return slices.ContainsFunc(p.Perms, func(s string) bool { return strings.HasPrefix(s, perm+":") })
}

// NavItem is an entry of the main navigation.
type NavItem struct {
	Path, Label string
	Current     bool
	// Icon names a symbol of the layout's sprite; Group the sidebar's
	// section, separated from the next by a rule.
	Icon, Group string
}

// page renders the page name with the layout.
func (s *Server) page(w http.ResponseWriter, r *http.Request, status int, name string, p Page) {
	p.Development = s.o.Development
	t, ok := s.pages.page[name]
	if !ok {
		slog.ErrorContext(r.Context(), "ui: no such page", "page", name)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.execute(w, r, status, template.Must(t.Clone()), "layout", p)
}

func (s *Server) execute(w http.ResponseWriter, r *http.Request, status int, t *template.Template, name string, data any) {
	var buf bytes.Buffer
	if err := t.Funcs(bound(nonce(r.Context()), themeOf(r))).ExecuteTemplate(&buf, name, data); err != nil {
		slog.ErrorContext(r.Context(), "ui: render", "template", name, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// stepUp sends the person to log in again at the session's issuer with
// acr, back to the page they were on (veho-authentication.md §5): the
// session's tenant is handed over to the new session.
func (s *Server) stepUp(w http.ResponseWriter, r *http.Request, acr string) {
	next := r.URL.RequestURI()
	if r.Method != http.MethodGet {
		next = "/ui/"
		if u, err := url.Parse(r.Header.Get("HX-Current-URL")); err == nil {
			next = u.RequestURI()
		}
	}
	target := "/ui/login/" + url.PathEscape(current(r).issuer) + "?" + url.Values{"next": {destination(next)}, "acr_values": {acr}}.Encode()
	go2(w, r, target)
}

// fragment renders the fragment name alone, for htmx.
func (s *Server) fragment(w http.ResponseWriter, r *http.Request, status int, name string, data any) {
	s.execute(w, r, status, template.Must(s.pages.fragment.Clone()), name, data)
}

// message answers status with the message page: an error, or a notice.
// An htmx request gets an alert instead: in the form's error container for
// 409 and 422 (its hx-status), else in the page's (as ligo's).
func (s *Server) message(w http.ResponseWriter, r *http.Request, status int, title, text string) {
	if r.Header.Get("HX-Request") != "" {
		if status != http.StatusConflict && status != http.StatusUnprocessableEntity {
			w.Header().Set("HX-Retarget", "#page-errors")
			w.Header().Set("HX-Reswap", "innerHTML")
		}
		s.fragment(w, r, status, "alert", map[string]string{"Message": text, "RequestID": w.Header().Get("X-Request-Id")})
		return
	}
	p := Page{Title: title, Content: map[string]string{"Text": text, "RequestID": w.Header().Get("X-Request-Id")}}
	if sess := current(r); sess != nil {
		p = s.frame(r, title, "")
		p.Content = map[string]string{"Text": text, "RequestID": w.Header().Get("X-Request-Id")}
	}
	s.page(w, r, status, "message", p)
}

// apiError shows a refusal of the API: a token the API no longer accepts
// signs the person in again; anything else is its problem's message, never
// more (veho-webui.md §5).
func (s *Server) apiError(w http.ResponseWriter, r *http.Request, err error) {
	st, _ := status.FromError(err)
	switch st.Code() {
	case codes.Unauthenticated:
		for _, d := range st.Details() {
			if info, ok := d.(*errdetails.ErrorInfo); ok && info.GetReason() == "step_up_required" {
				s.stepUp(w, r, info.GetMetadata()["acr_values"])
				return
			}
		}
		toLogin(w, r)
	case codes.PermissionDenied:
		s.message(w, r, http.StatusForbidden, "Refused", st.Message())
	case codes.NotFound:
		s.message(w, r, http.StatusNotFound, "Not found", st.Message())
	case codes.InvalidArgument:
		s.message(w, r, http.StatusUnprocessableEntity, "Refused", st.Message())
	case codes.FailedPrecondition, codes.AlreadyExists:
		for _, d := range st.Details() {
			if info, ok := d.(*errdetails.ErrorInfo); ok && info.GetReason() == "password_change_required" {
				go2(w, r, "/ui/password")
				return
			}
		}
		s.message(w, r, http.StatusConflict, "Refused", st.Message())
	case codes.ResourceExhausted:
		w.Header().Set("Retry-After", "5")
		s.message(w, r, http.StatusTooManyRequests, "Slow down", st.Message())
	default:
		slog.WarnContext(r.Context(), "ui: API call failed", "code", st.Code().String(), "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "Unavailable", "veho cannot answer now. Try again later.")
	}
}

// themeCookie keeps the person's theme in this browser: light or dark;
// none follows the system (veho-webui.md §4). app.js sets it.
const themeCookie = "veho_theme"

// themeOf is the theme the request's cookie picks, "" for the system's.
func themeOf(r *http.Request) string {
	if c, err := r.Cookie(themeCookie); err == nil && (c.Value == "light" || c.Value == "dark") {
		return c.Value
	}
	return ""
}
