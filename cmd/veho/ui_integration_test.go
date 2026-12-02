//go:build integration

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/dihedron/veho/internal/audit"
	"github.com/dihedron/veho/internal/store"
	"github.com/dihedron/veho/internal/testidp"
	"github.com/jackc/pgx/v5"
)

// uiLab is a node with the Web UI and two issuers, corp and other; alice
// (corp) is the admin of one tenant, bob (corp) the viewer of two.
type uiLab struct {
	corp, other *testidp.IdP
	origin      string
	tenants     [2]string
	roots       *x509.CertPool
	ca          string // the node's certificate
	src         string // the root of the endpoint src, once seeded
	db          *pgx.Conn
}

const uiOrigin = "https://localhost:18445"

func setupUI(t *testing.T) *uiLab {
	t.Helper()
	l := &uiLab{corp: testidp.New(t, "veho-api", "veho-cli"), other: testidp.New(t, "veho-api", "veho-cli"), origin: uiOrigin}
	dir := t.TempDir()
	var issuers []string
	for name, idp := range map[string]*testidp.IdP{"corp": l.corp, "other": l.other} {
		idp.Configure(uiOrigin+"/ui/callback/", false, false)
		secret := filepath.Join(dir, name+".secret")
		if err := os.WriteFile(secret, []byte(idp.WebSecret+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		issuers = append(issuers, `{name: `+name+`, client_id: veho-web, client_secret_file: "`+secret+`"}`)
	}
	_, crt := nodeWith(t, `ui: {enabled: true, external_origin: "`+uiOrigin+`", issuers: [`+strings.Join(issuers, ", ")+`]}
`, `rate_limit: {principal_per_second: 500}`, // a test's pages come faster than a person's
		`oidc: [{name: corp, issuer: "`+l.corp.URL+`", audience: veho-api, ca_file: "`+l.corp.CAFile+`", step_up: {acr_values: ["2"], max_age: 10m}},
    {name: other, issuer: "`+l.other.URL+`", audience: veho-api, ca_file: "`+l.other.CAFile+`"}]`)
	db := dbOptions{DSNEnv: "VEHO_TEST_DATABASE_URL"}
	for i := range l.tenants {
		l.tenants[i] = "ui-" + uuid.New().String()[:8]
		bt := &BootstrapTenantCommand{dbOptions: db, auditOptions: auditOptions{auditor: &audit.Recorder{}}}
		bt.Args.Name = l.tenants[i]
		_ = stdout(t, func() error { return bt.Execute(nil) })
	}
	for _, e := range []struct{ sub, tenant, role string }{{"alice", l.tenants[0], "tenant-admin"}, {"bob", l.tenants[0], "reader"}, {"bob", l.tenants[0], "operator"}, {"bob", l.tenants[1], "operator"}} {
		be := &BootstrapEntitlementCommand{dbOptions: db, auditOptions: auditOptions{auditor: &audit.Recorder{}}, Kind: "oidc", Issuer: l.corp.URL,
			Subject: e.sub, Tenant: e.tenant, Roles: []string{e.role}}
		_ = stdout(t, func() error { return be.Execute(nil) })
	}
	l.ca = crt
	l.roots = x509.NewCertPool()
	for _, f := range []string{crt, l.corp.CAFile, l.other.CAFile} {
		pem, _ := os.ReadFile(f)
		l.roots.AppendCertsFromPEM(pem)
	}
	ctx := context.Background()
	conn, err := store.Connect(ctx, os.Getenv("VEHO_TEST_DATABASE_URL"), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) })
	l.db = conn
	return l
}

// browser is a person's browser: cookies, the lab's CAs, redirects followed
// unless stop says otherwise.
type browser struct {
	t    *testing.T
	c    *http.Client
	stop func(*http.Request) bool
}

func (l *uiLab) browser(t *testing.T) *browser {
	jar, _ := cookiejar.New(nil)
	b := &browser{t: t}
	b.c = &http.Client{Jar: jar, Timeout: 20 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: l.roots, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(r *http.Request, _ []*http.Request) error {
			if b.stop != nil && b.stop(r) {
				return http.ErrUseLastResponse
			}
			return nil
		}}
	return b
}

type page struct {
	code   int
	body   string
	header http.Header
	url    *url.URL
}

func (b *browser) do(method, u string, form url.Values, headers ...string) page {
	b.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		b.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, u, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return page{code: resp.StatusCode, body: string(data), header: resp.Header, url: resp.Request.URL}
}

func (b *browser) get(u string) page { b.t.Helper(); return b.do("GET", u, nil) }

// session is the browser's session cookie.
func (b *browser) session() string {
	for _, c := range b.c.Jar.Cookies(&url.URL{Scheme: "https", Host: "localhost:18445", Path: "/"}) {
		if c.Name == "__Host-veho_session" {
			return c.Value
		}
	}
	return ""
}

var (
	refreshTo = regexp.MustCompile(`<meta http-equiv="refresh" content="0;url=([^"]+)">`)
	csrfMeta  = regexp.MustCompile(`<meta name="csrf-token" content="([0-9a-f]+)">`)
)

// login signs in from /ui/ and follows the page that navigates on.
func (b *browser) login(next string) page {
	b.t.Helper()
	p := b.get(uiOrigin + next)
	m := refreshTo.FindStringSubmatch(p.body)
	if p.code != http.StatusOK || m == nil {
		b.t.Fatalf("login: %d at %s: %s", p.code, p.url, p.body)
	}
	return b.get(uiOrigin + strings.ReplaceAll(m[1], "&amp;", "&"))
}

// post is an htmx POST from the UI's pages, with the CSRF token of csrfFrom.
func (b *browser) post(path string, form url.Values, csrfFrom page) page {
	b.t.Helper()
	m := csrfMeta.FindStringSubmatch(csrfFrom.body)
	if m == nil {
		b.t.Fatalf("no CSRF token in %s", csrfFrom.url)
	}
	return b.do("POST", uiOrigin+path, form, "X-CSRF-Token", m[1], "HX-Request", "true", "Origin", uiOrigin)
}

func (l *uiLab) sessions(t *testing.T, identity string) int {
	t.Helper()
	var n int
	if err := l.db.QueryRow(context.Background(), "select count(*) from veho.ui_sessions where identity = $1", identity).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// AU-T14 (UI-T3): login against the test issuers, and every way it is
// refused.
func TestUILogin(t *testing.T) {
	l := setupUI(t)
	alice := "oidc:" + l.corp.URL + "#alice"

	// two issuers: a choice, then corp; one tenant: preselected
	b := l.browser(t)
	if p := b.get(uiOrigin + "/ui/login"); p.code != http.StatusOK || !strings.Contains(p.body, `href="/ui/login/corp?next=%2fui%2f"`) {
		t.Fatalf("the choice of issuers: %d %s", p.code, p.body)
	}
	b.stop = func(r *http.Request) bool { return r.URL.Path == "/ui/login" }
	if p := b.get(uiOrigin + "/ui/sessions"); p.code != http.StatusSeeOther || p.header.Get("Location") != "/ui/login?next=%2Fui%2Fsessions" {
		t.Fatalf("no session: %d %v", p.code, p.header)
	}
	b.stop = nil
	p := b.login("/ui/login/corp?next=/ui/")
	if p.code != http.StatusOK || !strings.Contains(p.body, l.tenants[0]) || !strings.Contains(p.body, "Role: tenant-admin") || !strings.Contains(p.body, alice) {
		t.Fatalf("home after login: %d %s", p.code, p.body)
	}
	for _, h := range []string{"Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"} {
		if p.header.Get(h) == "" {
			t.Errorf("no %s", h)
		}
	}
	for _, c := range b.c.Jar.Cookies(&url.URL{Scheme: "https", Host: "localhost:18445", Path: "/"}) {
		if c.Name == "__Host-veho_login" {
			t.Error("the login cookie is left")
		}
	}

	// several tenants: chosen, never preselected (AU-1)
	l.corp.Set("bob", "1", time.Hour)
	bob := l.browser(t)
	p = bob.login("/ui/login/corp?next=/ui/sessions")
	if !strings.HasPrefix(p.url.Path, "/ui/tenant") || strings.Contains(strings.ReplaceAll(p.body, "aria-checked", ""), "checked") || !strings.Contains(p.body, l.tenants[1]) {
		t.Fatalf("the tenant choice: %s %s", p.url, p.body)
	}
	if got := bob.post("/ui/tenant", url.Values{"choice": {"not-mine/reader"}}, p); got.code != http.StatusForbidden {
		t.Errorf("a tenant of nobody's: %d", got.code)
	}
	if got := bob.post("/ui/tenant", url.Values{"choice": {l.tenants[1] + "/operator"}, "next": {"/ui/sessions"}}, p); got.code != http.StatusOK ||
		got.header.Get("HX-Redirect") != "/ui/sessions" {
		t.Errorf("pick a tenant: %d %v", got.code, got.header)
	}
	if got := bob.get(uiOrigin + "/ui/"); !strings.Contains(got.body, "Tenant: <strong>"+l.tenants[1]+"</strong>") || !strings.Contains(got.body, "Role: operator") {
		t.Errorf("home in the tenant picked: %s", got.body)
	}

	// no entitlement: no session (§6.1 step 5)
	l.corp.Set("mallory", "1", time.Hour)
	m := l.browser(t)
	if got := m.get(uiOrigin + "/ui/login/corp"); got.code != http.StatusForbidden || !strings.Contains(got.body, "may not use veho") {
		t.Errorf("no entitlement: %d %s", got.code, got.body)
	}
	if n := l.sessions(t, "oidc:"+l.corp.URL+"#mallory"); n != 0 {
		t.Errorf("mallory has %d sessions", n)
	}
	l.corp.Set("alice", "1", time.Hour)

	// a destination outside /ui/ goes home (AU-4)
	if got := l.browser(t).login("/ui/login/corp?next=https://evil.example/"); got.url.String() != uiOrigin+"/ui/" {
		t.Errorf("an outside destination: %s", got.url)
	}

	// the IdP's redirect to the callback, held to be tampered with
	held := func() (*browser, *url.URL) {
		b := l.browser(t)
		b.stop = func(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/ui/callback/") }
		p := b.get(uiOrigin + "/ui/login/corp")
		cb, err := url.Parse(p.header.Get("Location"))
		if p.code != http.StatusFound || err != nil {
			t.Fatalf("held at the callback: %d %v", p.code, p.header)
		}
		b.stop = nil
		return b, cb
	}
	refused := func(name string, b *browser, u string, code int) {
		t.Helper()
		if got := b.get(u); got.code != code {
			t.Errorf("%s: %d, want %d: %s", name, got.code, code, got.body)
		}
	}
	b2, cb := held()
	q := cb.Query()
	q.Set("state", "forged")
	refused("wrong state", b2, uiOrigin+"/ui/callback/corp?"+q.Encode(), http.StatusBadRequest)
	b2, cb = held()
	q = cb.Query()
	q.Set("iss", l.other.URL)
	refused("another iss", b2, uiOrigin+"/ui/callback/corp?"+q.Encode(), http.StatusBadRequest)
	b2, cb = held()
	refused("another issuer's callback", b2, uiOrigin+"/ui/callback/other?"+cb.RawQuery, http.StatusBadRequest)
	b2, cb = held()
	refused("no login cookie", l.browser(t), cb.String(), http.StatusBadRequest)
	// replayed: the same cookie and code a second time
	b2, cb = held()
	jar := b2.c.Jar.Cookies(&url.URL{Scheme: "https", Host: "localhost:18445", Path: "/"})
	if got := b2.get(cb.String()); got.code != http.StatusOK {
		t.Fatalf("the held login: %d %s", got.code, got.body)
	}
	replay := l.browser(t)
	replay.c.Jar.SetCookies(&url.URL{Scheme: "https", Host: "localhost:18445", Path: "/"}, jar)
	refused("a replayed login", replay, cb.String(), http.StatusUnauthorized)
	// a nonce changed on the way to the IdP: the ID token's differs
	n := l.browser(t)
	n.stop = func(r *http.Request) bool { return strings.HasPrefix(r.URL.String(), l.corp.URL) }
	got := n.get(uiOrigin + "/ui/login/corp")
	authz, _ := url.Parse(got.header.Get("Location"))
	q = authz.Query()
	q.Set("nonce", "forged")
	authz.RawQuery = q.Encode()
	n.stop = nil
	refused("another nonce", n, authz.String(), http.StatusUnauthorized)
}

// AU-T15 (UI-T3): the session's timeouts, refresh, logouts; cookies and
// bearers each on their own side; CSRF refused before the session is
// touched.
func TestUISession(t *testing.T) {
	l := setupUI(t)
	ctx := context.Background()
	alice := "oidc:" + l.corp.URL + "#alice"
	b := l.browser(t)
	home := b.login("/ui/login/corp?next=/ui/")
	if home.code != http.StatusOK {
		t.Fatalf("login: %d", home.code)
	}
	cookie := b.session()
	// the database has its hash, not the cookie, nor the tokens in clear
	var leak bool
	if err := l.db.QueryRow(ctx, `select exists (select 1 from veho.ui_sessions s where s::text like '%' || $1 || '%' or position($2::bytea in s.tokens) > 0)`,
		cookie, []byte("eyJ")).Scan(&leak); err != nil || leak {
		t.Errorf("the cookie or a token in clear: %v %v", leak, err)
	}

	// cookies are not credentials on /v1, nor bearers on /ui
	b.stop = func(*http.Request) bool { return true }
	if p := b.get(uiOrigin + "/v1/jobs"); p.code != http.StatusUnauthorized {
		t.Errorf("the session cookie on /v1: %d", p.code)
	}
	if p := b.do("GET", uiOrigin+"/ui/", nil, "Authorization", "Bearer "+l.corp.Sign(map[string]any{"sub": "alice"})); p.code != http.StatusBadRequest {
		t.Errorf("a bearer on /ui: %d", p.code)
	}

	// CSRF: refused without the token, with another origin; the session
	// untouched
	seen := func() time.Time {
		var at time.Time
		if err := l.db.QueryRow(ctx, "select last_seen_at from veho.ui_sessions where identity = $1", alice).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	before := seen()
	m := csrfMeta.FindStringSubmatch(home.body)
	for name, h := range map[string][]string{
		"no token":       {"Origin", uiOrigin},
		"another token":  {"X-CSRF-Token", strings.Repeat("0", 64), "Origin", uiOrigin},
		"another origin": {"X-CSRF-Token", m[1], "Origin", "https://evil.example"},
		"cross-site":     {"X-CSRF-Token", m[1], "Sec-Fetch-Site", "cross-site"},
	} {
		if p := b.do("POST", uiOrigin+"/ui/logout", url.Values{}, h...); p.code != http.StatusForbidden {
			t.Errorf("CSRF %s: %d", name, p.code)
		}
	}
	if after := seen(); !after.Equal(before) || l.sessions(t, alice) != 1 {
		t.Errorf("a refused request touched the session: %v, %v", before, after)
	}
	b.stop = nil

	// refresh: a short token is refreshed; two requests at once refresh
	// once, the rotated refresh token never presented again
	l.corp.Set("alice", "1", 20*time.Second)
	short := l.browser(t)
	short.login("/ui/login/corp?next=/ui/")
	l.corp.Set("alice", "1", time.Hour)
	refreshes, _, _ := l.corp.Counts()
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if p := short.get(uiOrigin + "/ui/"); p.code != http.StatusOK {
				t.Errorf("a page while refreshing: %d", p.code)
			}
		})
	}
	wg.Wait()
	if now, reused, _ := l.corp.Counts(); now-refreshes != 1 || reused != 0 {
		t.Errorf("refreshes %d, reused %d: want 1, 0", now-refreshes, reused)
	}

	// an unreachable issuer: the page works while the token lasts, then
	// says so; the session is kept
	l.corp.Set("alice", "1", 6*time.Second)
	down := l.browser(t)
	down.login("/ui/login/corp?next=/ui/")
	l.corp.Configure(uiOrigin+"/ui/callback/", false, true)
	if p := down.get(uiOrigin + "/ui/"); p.code != http.StatusOK {
		t.Errorf("issuer down, token valid: %d", p.code)
	}
	time.Sleep(6 * time.Second)
	if p := down.get(uiOrigin + "/ui/"); p.code != http.StatusServiceUnavailable || !strings.Contains(p.body, "identity provider is unavailable") {
		t.Errorf("issuer down, token expired: %d", p.code)
	}
	l.corp.Set("alice", "1", time.Hour)
	l.corp.Configure(uiOrigin+"/ui/callback/", false, false)
	if p := down.get(uiOrigin + "/ui/"); p.code != http.StatusOK {
		t.Errorf("issuer back: %d", p.code)
	}

	// a refused refresh ends the session
	l.corp.Set("alice", "1", 20*time.Second)
	refused := l.browser(t)
	refused.login("/ui/login/corp?next=/ui/")
	l.corp.Configure(uiOrigin+"/ui/callback/", true, false)
	refused.stop = func(r *http.Request) bool { return r.URL.Path == "/ui/login" }
	if p := refused.get(uiOrigin + "/ui/"); p.code != http.StatusSeeOther {
		t.Errorf("a refused refresh: %d", p.code)
	}
	l.corp.Configure(uiOrigin+"/ui/callback/", false, false)
	l.corp.Set("alice", "1", time.Hour)

	// idle and absolute timeouts
	for name, q := range map[string]string{
		"idle":     "update veho.ui_sessions set last_seen_at = now() - interval '31 minutes' where id_sha256 = sha256($1::bytea)",
		"absolute": "update veho.ui_sessions set created_at = now() - interval '9 hours' where id_sha256 = sha256($1::bytea)",
	} {
		s := l.browser(t)
		s.login("/ui/login/corp?next=/ui/")
		if _, err := l.db.Exec(ctx, q, []byte(s.session())); err != nil {
			t.Fatal(err)
		}
		s.stop = func(r *http.Request) bool { return r.URL.Path == "/ui/login" }
		if p := s.get(uiOrigin + "/ui/"); p.code != http.StatusSeeOther {
			t.Errorf("%s timeout: %d", name, p.code)
		}
	}

	// the sessions page lists alice's; one ended from another
	p := b.get(uiOrigin + "/ui/sessions")
	if n := strings.Count(p.body, `hx-post="/ui/sessions/`); n != l.sessions(t, alice) || !strings.Contains(p.body, "this one") {
		t.Errorf("sessions listed %d, stored %d", n, l.sessions(t, alice))
	}

	// back-channel logout by sid ends that session only
	other := l.browser(t)
	other.login("/ui/login/corp?next=/ui/")
	sid := l.corp.LastSID
	if n := l.sessions(t, alice); n < 2 {
		t.Fatalf("%d sessions", n)
	}
	before2 := l.sessions(t, alice)
	bc := l.browser(t)
	if p := bc.do("POST", uiOrigin+"/ui/backchannel-logout/corp", url.Values{"logout_token": {l.corp.LogoutToken("", sid)}}); p.code != http.StatusOK {
		t.Fatalf("back-channel logout: %d %s", p.code, p.body)
	}
	if n := l.sessions(t, alice); n != before2-1 {
		t.Errorf("after the back-channel logout: %d sessions, want %d", n, before2-1)
	}
	other.stop = func(r *http.Request) bool { return r.URL.Path == "/ui/login" }
	if p := other.get(uiOrigin + "/ui/"); p.code != http.StatusSeeOther {
		t.Errorf("the session logged out by its issuer: %d", p.code)
	}
	if p := bc.do("POST", uiOrigin+"/ui/backchannel-logout/corp", url.Values{"logout_token": {l.other.LogoutToken("alice", "")}}); p.code != http.StatusBadRequest {
		t.Errorf("another issuer's logout token: %d", p.code)
	}

	// logout: the row gone, the refresh token revoked, the issuer's end
	// session next
	before3 := l.sessions(t, alice)
	revoked := len(l.corp.Revoked)
	if p := b.post("/ui/logout", url.Values{}, home); p.code != http.StatusOK || !strings.HasPrefix(p.header.Get("HX-Redirect"), l.corp.URL+"/logout?") {
		t.Errorf("logout: %d %v", p.code, p.header)
	}
	if n := l.sessions(t, alice); n != before3-1 || len(l.corp.Revoked) != revoked+1 {
		t.Errorf("after logout: %d sessions (want %d), %d revoked", n, before3-1, len(l.corp.Revoked)-revoked)
	}
}

// seed gives tenant 0 the file endpoints src (with obj, 1 MiB) and dst,
// through the CLI with an admin's API key, and a writer of files.
func (l *uiLab) seed(t *testing.T) (*cli, func(name, content string) string) {
	t.Helper()
	ba := &BootstrapAPIKeyCommand{dbOptions: dbOptions{DSNEnv: "VEHO_TEST_DATABASE_URL"}, auditOptions: auditOptions{auditor: &audit.Recorder{}},
		Tenant: l.tenants[0], Role: "tenant-admin", Name: "ui-admin"}
	t.Setenv("VEHO_TOKEN", stdout(t, func() error { return ba.Execute(nil) }))
	c := &cli{t: t, url: uiOrigin, ca: l.ca, api: "grpc"}
	src, dst, files := t.TempDir(), t.TempDir(), t.TempDir()
	l.src = src
	if err := os.WriteFile(filepath.Join(src, "obj"), []byte(strings.Repeat("v", 1<<20)), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		p := filepath.Join(files, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, root := range map[string]string{"src": src, "dst": dst} {
		ep := &EndpointCreateCommand{apiOptions: c.opts("json"), Driver: "file",
			endpointFlags: endpointFlags{Location: "lab-a", ConfigFile: write(name+".json", `{"root": "`+root+`"}`)}}
		ep.Args.Name = name
		c.must(ep)
	}
	return c, write
}

// UI-T4 (reading) and UI-T5: the dashboard, the jobs and a job's page over
// a job copied and one failed; a job's live part is a 304 while unchanged
// and polls no more once settled; another tenant's job is not found.
func TestUIJobs(t *testing.T) {
	l := setupUI(t)
	c, write := l.seed(t)
	pol := write("policy.json", `{"destinations": [{"endpoint": "dst", "path": "out/obj"}]}`)
	submit := func(path string) string {
		sub := &JobSubmitCommand{apiOptions: c.opts("json"), Source: "src:" + path, PolicyFile: pol, Labels: []string{"run=ui"}}
		id := field(t, c.must(sub), "id")
		w := &JobWaitCommand{apiOptions: c.opts("json")}
		w.Args.ID = id
		_ = c.run(w)
		return id
	}
	ok, bad := submit("obj"), submit("missing")

	l.corp.Set("alice", "1", time.Hour)
	b := l.browser(t)
	if p := b.login("/ui/login/corp?next=/ui/"); p.code != http.StatusOK || !strings.Contains(p.body, "Failed in the last 24 hours") ||
		!strings.Contains(p.body, `href="/ui/jobs/`+bad+`"`) || strings.Contains(p.body, `href="/ui/jobs/`+ok+`"`) {
		t.Fatalf("dashboard: %d %s", p.code, p.body)
	}
	if p := b.get(uiOrigin + "/ui/jobs?label=run%3Dui"); p.code != http.StatusOK || !strings.Contains(p.body, ok) || !strings.Contains(p.body, bad) {
		t.Errorf("jobs: %d %s", p.code, p.body)
	}
	if p := b.get(uiOrigin + "/ui/jobs?state=FAILED&since=1h"); !strings.Contains(p.body, bad) || strings.Contains(p.body, ok) {
		t.Errorf("failed jobs: %s", p.body)
	}
	// htmx gets the table alone, the page's scripts left out (Trusted Types)
	if p := b.do("GET", uiOrigin+"/ui/jobs?state=FAILED", nil, "HX-Request", "true"); p.code != http.StatusOK || strings.Contains(p.body, "<script") ||
		!strings.HasPrefix(strings.TrimSpace(p.body), `<div id="jobs"`) || !strings.Contains(p.body, bad) {
		t.Errorf("the jobs' table for htmx: %d %s", p.code, p.body)
	}
	if p := b.do("GET", uiOrigin+"/ui/jobs/"+bad+"?part=transfers", nil, "HX-Request", "true"); strings.Contains(p.body, "<script") ||
		!strings.HasPrefix(strings.TrimSpace(p.body), `<div id="transfers"`) {
		t.Errorf("the transfers' table for htmx: %d %s", p.code, p.body)
	}
	if p := b.do("GET", uiOrigin+"/ui/jobs", nil, "HX-Request", "true", "HX-History-Restore-Request", "true"); !strings.Contains(p.body, "<html") {
		t.Errorf("a history restore gets the whole page: %s", p.body)
	}
	if p := b.get(uiOrigin + "/ui/jobs?label=run"); p.code != http.StatusUnprocessableEntity {
		t.Errorf("a label without a value: %d", p.code)
	}
	p := b.get(uiOrigin + "/ui/jobs/" + ok)
	if p.code != http.StatusOK || !strings.Contains(p.body, "SUCCEEDED") || !strings.Contains(p.body, "out/obj") || strings.Contains(p.body, "hx-trigger") {
		t.Errorf("a settled job: %d %s", p.code, p.body)
	}
	if p := b.get(uiOrigin + "/ui/jobs/" + bad); !strings.Contains(p.body, "FAILED") || !strings.Contains(p.body, "Last error") {
		t.Errorf("a failed job: %s", p.body)
	}
	live := b.get(uiOrigin + "/ui/jobs/" + ok + "/live")
	tag := live.header.Get("ETag")
	if live.code != http.StatusOK || tag == "" || !strings.Contains(live.body, `id="job-live"`) || strings.Contains(live.body, "<html") {
		t.Fatalf("the live part: %d %q %s", live.code, tag, live.body)
	}
	if p := b.do("GET", uiOrigin+"/ui/jobs/"+ok+"/live", nil, "If-None-Match", tag, "HX-Request", "true"); p.code != http.StatusNotModified || p.body != "" {
		t.Errorf("an unchanged job: %d %s", p.code, p.body)
	}
	if p := b.do("GET", uiOrigin+"/ui/jobs/"+ok+"/live", nil, "If-None-Match", `"stale"`); p.code != http.StatusOK {
		t.Errorf("a changed job: %d", p.code)
	}
	if p := b.get(uiOrigin + "/ui/jobs/" + uuid.New().String()); p.code != http.StatusNotFound {
		t.Errorf("no such job: %d", p.code)
	}

	// step 3: submission, with a named policy and inline; retry and cancel
	pc := &PolicyCreateCommand{apiOptions: c.opts("json"), File: pol}
	pc.Args.Name = "to-dst"
	c.must(pc)
	if p := b.get(uiOrigin + "/ui/jobs"); !strings.Contains(p.body, `href="/ui/jobs/new"`) {
		t.Errorf("an admin is not offered a submission: %s", p.body)
	}
	form := b.get(uiOrigin + "/ui/jobs/new")
	key := regexp.MustCompile(`name="idempotency_key" value="([^"]+)"`).FindStringSubmatch(form.body)
	if form.code != http.StatusOK || key == nil || !strings.Contains(form.body, `<option value="src">`) || !strings.Contains(form.body, `<option value="to-dst">`) {
		t.Fatalf("the submission form: %d %s", form.code, form.body)
	}
	named := url.Values{"idempotency_key": {key[1]}, "endpoint": {"src"}, "path": {"obj"}, "policy_kind": {"named"}, "policy": {"to-dst"}, "labels": {"run=ui-form"}}
	first := b.post("/ui/jobs", named, form)
	if first.code != http.StatusOK || !strings.HasPrefix(first.header.Get("HX-Redirect"), "/ui/jobs/") {
		t.Fatalf("submit, named: %d %v %s", first.code, first.header, first.body)
	}
	if again := b.post("/ui/jobs", named, form); again.header.Get("HX-Redirect") != first.header.Get("HX-Redirect") {
		t.Errorf("the form sent twice made two jobs: %s, %s", first.header.Get("HX-Redirect"), again.header.Get("HX-Redirect"))
	}
	if p := b.get(uiOrigin + first.header.Get("HX-Redirect")); !strings.Contains(p.body, "to-dst") || !strings.Contains(p.body, "run=ui-form") {
		t.Errorf("the job submitted: %s", p.body)
	}
	inline := url.Values{"idempotency_key": {uuid.NewV7().String()}, "endpoint": {"src"}, "path": {"obj"}, "policy_kind": {"inline"},
		"document": {`{"destinations": [{"endpoint": "dst", "path": "inline/obj"}]}`}}
	if p := b.post("/ui/jobs", inline, form); p.code != http.StatusOK || !strings.HasPrefix(p.header.Get("HX-Redirect"), "/ui/jobs/") {
		t.Errorf("submit, inline: %d %s", p.code, p.body)
	}
	for doc, want := range map[string]string{`{"destinations": [`: "not valid JSON", `{"destinations": []}`: "not valid"} {
		inline.Set("document", doc)
		inline.Set("idempotency_key", uuid.NewV7().String())
		if p := b.post("/ui/jobs", inline, form); p.code != http.StatusUnprocessableEntity || p.header.Get("HX-Retarget") != "" ||
			!strings.Contains(p.body, `class="alert"`) || !strings.Contains(p.body, want) {
			t.Errorf("submit %s: %d %v %s", doc, p.code, p.header, p.body)
		}
	}
	jp := b.get(uiOrigin + "/ui/jobs/" + bad)
	if !strings.Contains(jp.body, `hx-post="/ui/jobs/`+bad+`/retry"`) || strings.Contains(jp.body, "/cancel") {
		t.Errorf("a failed job offers retry, not cancel: %s", jp.body)
	}
	if p := b.post("/ui/jobs/"+bad+"/retry", url.Values{}, jp); p.code != http.StatusOK || p.header.Get("HX-Redirect") != "/ui/jobs/"+bad {
		t.Errorf("retry: %d %v %s", p.code, p.header, p.body)
	}
	if p := b.post("/ui/jobs/"+ok+"/cancel", url.Values{}, jp); p.code != http.StatusConflict || p.header.Get("HX-Retarget") != "" || !strings.Contains(p.body, `class="alert"`) {
		t.Errorf("cancel a job that succeeded: %d %v %s", p.code, p.header, p.body)
	}

	// bob, a viewer here, is offered nothing, and refused when he forces it
	l.corp.Set("bob", "1", time.Hour)
	bob := l.browser(t)
	tp := bob.login("/ui/login/corp?next=/ui/jobs")
	if got := bob.post("/ui/tenant", url.Values{"choice": {l.tenants[0] + "/reader"}}, tp); got.code != http.StatusOK {
		t.Fatalf("pick a tenant: %d", got.code)
	}
	vp := bob.get(uiOrigin + "/ui/jobs/" + bad)
	if strings.Contains(vp.body, "/retry") || strings.Contains(vp.body, "/cancel") || strings.Contains(bob.get(uiOrigin+"/ui/jobs").body, "/ui/jobs/new") {
		t.Errorf("a viewer is offered actions: %s", vp.body)
	}
	if p := bob.post("/ui/jobs/"+bad+"/cancel", url.Values{}, vp); p.code != http.StatusForbidden || p.header.Get("HX-Retarget") != "#page-errors" {
		t.Errorf("a viewer cancels: %d %v %s", p.code, p.header, p.body)
	}

	// in the other tenant, bob does not see the job
	if got := bob.post("/ui/tenant", url.Values{"choice": {l.tenants[1] + "/operator"}}, tp); got.code != http.StatusOK {
		t.Fatalf("pick a tenant: %d", got.code)
	}
	if p := bob.get(uiOrigin + "/ui/jobs/" + ok); p.code != http.StatusNotFound {
		t.Errorf("another tenant's job: %d", p.code)
	}
	if p := bob.get(uiOrigin + "/ui/jobs"); p.code != http.StatusOK || strings.Contains(p.body, ok) || !strings.Contains(p.body, "No job matches") {
		t.Errorf("another tenant's jobs: %d %s", p.code, p.body)
	}
}

// UI-T9 through the node, and step-up from the UI: the policy editor's
// sync and tab switch, policies created and versioned from the form and
// from JSON, an unknown field refused by the API; grants need a stronger
// login, which hands the session's tenant over and ends the old session.
func TestUIPolicies(t *testing.T) {
	l := setupUI(t)
	l.seed(t)
	l.corp.Set("alice", "1", time.Hour)
	alice := "oidc:" + l.corp.URL + "#alice"
	b := l.browser(t)
	b.login("/ui/login/corp?next=/ui/")
	edit := b.get(uiOrigin + "/ui/policies/new")
	if edit.code != http.StatusOK || !strings.Contains(edit.body, `id="policy-editor"`) || !strings.Contains(edit.body, `aria-selected="true"`) {
		t.Fatalf("the editor: %d %s", edit.code, edit.body)
	}

	// typing in Advanced: the form follows, out of band; and back
	sync := b.post("/ui/policies/editor/sync", url.Values{"tab": {"json"}, "document": {`{"destinations": [{"endpoint": "dst", "path": "x"}]}`}}, edit)
	if sync.code != http.StatusOK || !strings.Contains(sync.body, "The policy is valid.") || !strings.Contains(sync.body, `id="editor-form-tab" role="tabpanel" aria-labelledby="tab-form" hx-swap-oob="true"`) ||
		!strings.Contains(sync.body, `<option selected>dst</option>`) || strings.Contains(sync.body, `id="editor-json-tab"`) {
		t.Errorf("sync from Advanced: %d %v %s", sync.code, sync.header, sync.body)
	}
	if p := b.post("/ui/policies/editor/sync", url.Values{"tab": {"json"}, "document": {"{\n\"destinations\": ["}}, edit); !strings.Contains(p.body, "does not parse: line 2") {
		t.Errorf("sync, JSON that does not parse: %s", p.body)
	}
	if p := b.post("/ui/policies/editor/sync", url.Values{"tab": {"json"}, "document": {`{"destinations": [{"endpoint": "nope", "path": "x"}]}`}}, edit); !strings.Contains(p.body, "Not valid yet") {
		t.Errorf("sync, an unknown endpoint: %s", p.body)
	}
	form := url.Values{"tab": {"form"}, "document": {`{"destinations": []}`}, "d_endpoint": {"dst", ""}, "d_path": {"a/b", ""}, "min_copies": {"1"}, "overwrite": {"skip"}}
	if p := b.post("/ui/policies/editor/sync", form, edit); !strings.Contains(p.body, `aria-labelledby="tab-json" hx-swap-oob="true" hidden`) || !strings.Contains(p.body, "&#34;overwrite&#34;: &#34;skip&#34;") {
		t.Errorf("sync from the form: %v %s", p.header, p.body)
	}
	if p := b.post("/ui/policies/editor", func() url.Values { f := url.Values{}; maps.Copy(f, form); f.Set("show", "json"); return f }(), edit); !strings.Contains(p.body, `id="tab-json" aria-controls="editor-json-tab" aria-selected="true"`) ||
		strings.Contains(p.body, "hx-swap-oob") {
		t.Errorf("switch to Advanced: %s", p.body)
	}

	// created from the form, then a version from JSON; an unknown field refused
	form.Set("name", "p1")
	if p := b.post("/ui/policies", form, edit); p.code != http.StatusOK || p.header.Get("HX-Redirect") != "/ui/policies/p1" {
		t.Fatalf("create from the form: %d %s", p.code, p.body)
	}
	v2 := url.Values{"name": {"p1"}, "tab": {"json"}, "document": {`{"destinations": [{"endpoint": "dst", "path": "c"}], "deadline": "1h"}`}}
	if p := b.post("/ui/policies", v2, edit); p.code != http.StatusOK {
		t.Fatalf("a version from JSON: %d %s", p.code, p.body)
	}
	v2.Set("document", `{"destinations": [{"endpoint": "dst", "path": "c"}], "future": 1}`)
	if p := b.post("/ui/policies", v2, edit); p.code != http.StatusUnprocessableEntity || !strings.Contains(p.body, "future") {
		t.Errorf("an unknown field: %d %s", p.code, p.body)
	}
	show := b.get(uiOrigin + "/ui/policies/p1")
	if !strings.Contains(show.body, "Version 2 (the latest)") || !strings.Contains(show.body, "&#34;deadline&#34;: &#34;1h0m0s&#34;") {
		t.Errorf("the policy: %s", show.body)
	}
	if p := b.get(uiOrigin + "/ui/policies/p1?version=1"); !strings.Contains(p.body, "Version 1</h2>") || !strings.Contains(p.body, "&#34;skip&#34;") {
		t.Errorf("version 1: %s", p.body)
	}
	if p := b.get(uiOrigin + "/ui/policies"); !strings.Contains(p.body, `href="/ui/policies/p1"`) {
		t.Errorf("the policies: %s", p.body)
	}

	// grants are sensitive: a login with acr 2 first, back to the page
	grant := url.Values{"grantee": {"group:" + l.corp.URL + "#ops", ""}, "permission": {"submit", "submit"}}
	p := b.do("POST", uiOrigin+"/ui/policies/p1/grants", grant, "X-CSRF-Token", csrfMeta.FindStringSubmatch(show.body)[1],
		"HX-Request", "true", "Origin", uiOrigin, "HX-Current-URL", uiOrigin+"/ui/policies/p1")
	target := p.header.Get("HX-Redirect")
	if p.code != http.StatusOK || target != "/ui/login/corp?acr_values=2&next=%2Fui%2Fpolicies%2Fp1" {
		t.Fatalf("grants without step-up: %d %q %s", p.code, target, p.body)
	}
	l.corp.Set("alice", "2", time.Hour)
	again := b.login(target)
	if again.url.Path != "/ui/policies/p1" || l.sessions(t, alice) != 1 {
		t.Fatalf("after the step-up: %s, %d sessions", again.url, l.sessions(t, alice))
	}
	if p := b.post("/ui/policies/p1/grants", grant, again); p.code != http.StatusOK || p.header.Get("HX-Redirect") != "/ui/policies/p1" {
		t.Errorf("grants after the step-up: %d %v %s", p.code, p.header, p.body)
	}
	if p := b.get(uiOrigin + "/ui/policies/p1"); !strings.Contains(p.body, `value="group:`+l.corp.URL+`#ops"`) {
		t.Errorf("the grant: %s", p.body)
	}

	// bob, of two tenants: the step-up keeps the tenant he is in
	l.corp.Set("bob", "1", time.Hour)
	bob := l.browser(t)
	tp := bob.login("/ui/login/corp?next=/ui/policies/p1")
	if got := bob.post("/ui/tenant", url.Values{"choice": {l.tenants[0] + "/operator"}}, tp); got.code != http.StatusOK {
		t.Fatalf("pick a tenant: %d", got.code)
	}
	bp := bob.get(uiOrigin + "/ui/policies/p1")
	p = bob.do("POST", uiOrigin+"/ui/policies/p1/grants", grant, "X-CSRF-Token", csrfMeta.FindStringSubmatch(bp.body)[1],
		"HX-Request", "true", "Origin", uiOrigin, "HX-Current-URL", uiOrigin+"/ui/policies/p1")
	l.corp.Set("bob", "2", time.Hour)
	if after := bob.login(p.header.Get("HX-Redirect")); after.url.Path != "/ui/policies/p1" || !strings.Contains(after.body, "Tenant: <strong>"+l.tenants[0]+"</strong>") {
		t.Errorf("bob after the step-up: %s %s", after.url, after.body)
	}
}

// UI-T4 for the endpoints: an admin creates one from its driver's form
// after a step-up, updates, tests and checks it; a bad configuration is
// refused in the form; a viewer sees the endpoints, no action, and a
// dashboard without the admin's checks.
func TestUIEndpoints(t *testing.T) {
	l := setupUI(t)
	l.seed(t)
	l.corp.Set("alice", "2", time.Hour) // already stepped up
	b := l.browser(t)
	b.login("/ui/login/corp?next=/ui/")
	list := b.get(uiOrigin + "/ui/endpoints")
	if !strings.Contains(list.body, `href="/ui/endpoints/src"`) || !strings.Contains(list.body, `href="/ui/endpoints/new"`) {
		t.Fatalf("endpoints: %s", list.body)
	}
	form := b.get(uiOrigin + "/ui/endpoints/new?driver=file")
	if !strings.Contains(form.body, `name="c.root"`) || !strings.Contains(form.body, `<option selected>file</option>`) {
		t.Fatalf("the form of the file driver: %s", form.body)
	}
	root := t.TempDir()
	create := url.Values{"driver": {"file"}, "name": {"e2"}, "location": {"lab-a"}, "c.root": {root}}
	if p := b.post("/ui/endpoints", create, form); p.code != http.StatusOK || p.header.Get("HX-Redirect") != "/ui/endpoints/e2" {
		t.Fatalf("create: %d %v %s", p.code, p.header, p.body)
	}
	create.Set("name", "e3")
	create.Set("c.root", "/etc")
	if p := b.post("/ui/endpoints", create, form); p.code != http.StatusUnprocessableEntity || !strings.Contains(p.body, `class="alert"`) {
		t.Errorf("a root outside the driver's: %d %s", p.code, p.body)
	}
	edit := b.get(uiOrigin + "/ui/endpoints/e2/edit")
	if !strings.Contains(edit.body, `value="`+root+`"`) {
		t.Errorf("the edit form: %s", edit.body)
	}
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if p := b.post("/ui/endpoints/e2", url.Values{"location": {"lab-a"}, "c.root": {sub}}, edit); p.code != http.StatusOK {
		t.Fatalf("update: %d %s", p.code, p.body)
	}
	page := b.get(uiOrigin + "/ui/endpoints/e2")
	if !strings.Contains(page.body, sub) || !strings.Contains(page.body, "Network checks") {
		t.Errorf("the endpoint: %s", page.body)
	}
	if p := b.post("/ui/endpoints/e2/test", url.Values{}, page); p.code != http.StatusOK || !strings.Contains(p.body, "The test passed") {
		t.Errorf("test: %d %s", p.code, p.body)
	}
	if p := b.post("/ui/endpoints/e2/check", url.Values{}, page); p.code != http.StatusOK || p.header.Get("HX-Redirect") != "/ui/endpoints/e2" {
		t.Errorf("check: %d %s", p.code, p.body)
	}

	// bob, a viewer: the endpoints and the dashboard, nothing to act on
	l.corp.Set("bob", "1", time.Hour)
	bob := l.browser(t)
	tp := bob.login("/ui/login/corp?next=/ui/endpoints")
	if got := bob.post("/ui/tenant", url.Values{"choice": {l.tenants[0] + "/reader"}}, tp); got.code != http.StatusOK {
		t.Fatalf("pick a tenant: %d", got.code)
	}
	if p := bob.get(uiOrigin + "/ui/"); p.code != http.StatusOK || strings.Contains(p.body, "<h2>Endpoints</h2>") {
		t.Errorf("a viewer's dashboard: %d %s", p.code, p.body)
	}
	vp := bob.get(uiOrigin + "/ui/endpoints/e2")
	if vp.code != http.StatusOK || strings.Contains(vp.body, "/edit") || strings.Contains(vp.body, "/test") || strings.Contains(vp.body, "Network checks") {
		t.Errorf("a viewer's endpoint: %d %s", vp.code, vp.body)
	}
	if p := bob.post("/ui/endpoints/e2/test", url.Values{}, vp); p.code != http.StatusForbidden {
		t.Errorf("a viewer tests: %d", p.code)
	}
}

// UI-T6 for the secrets: set, replaced and deleted by an admin, the value
// in no response, every response no-store; a viewer is refused.
func TestUISecrets(t *testing.T) {
	l := setupUI(t)
	l.corp.Set("alice", "2", time.Hour)
	b := l.browser(t)
	home := b.login("/ui/login/corp?next=/ui/")
	if !strings.Contains(home.body, `href="/ui/secrets"`) {
		t.Errorf("an admin has no Secrets: %s", home.body)
	}
	canary := "canary-" + uuid.New().String()
	var seen []page
	pg := b.get(uiOrigin + "/ui/secrets")
	seen = append(seen, pg)
	for i, v := range []string{canary + "\r\nsecond line", canary + "-2"} {
		p := b.post("/ui/secrets", url.Values{"name": {"s1"}, "value": {v}}, pg)
		if p.code != http.StatusOK || p.header.Get("HX-Redirect") != "/ui/secrets" {
			t.Fatalf("set %d: %d %s", i, p.code, p.body)
		}
		pg = b.get(uiOrigin + "/ui/secrets")
		seen = append(seen, p, pg)
	}
	if !strings.Contains(pg.body, `<td class="mono">s1</td><td class="num">2</td>`) {
		t.Errorf("the secret, version 2: %s", pg.body)
	}
	var stored int
	if err := l.db.QueryRow(context.Background(), "select count(*) from veho.secrets where name = 's1'").Scan(&stored); err != nil || stored != 1 {
		t.Errorf("stored: %v %d", err, stored)
	}
	if p := b.post("/ui/secrets", url.Values{"name": {"s2"}}, pg); p.code != http.StatusUnprocessableEntity {
		t.Errorf("no value: %d", p.code)
	}
	if p := b.post("/ui/secrets/s1/delete", url.Values{}, pg); p.code != http.StatusOK {
		t.Errorf("delete: %d %s", p.code, p.body)
	}
	pg = b.get(uiOrigin + "/ui/secrets")
	seen = append(seen, pg)
	if strings.Contains(pg.body, ">s1<") {
		t.Errorf("deleted, still listed: %s", pg.body)
	}
	for _, p := range seen {
		if strings.Contains(p.body, canary) || strings.Contains(fmt.Sprint(p.header), canary) || p.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: the value, or not no-store: %v", p.url, p.header)
		}
	}

	l.corp.Set("bob", "1", time.Hour)
	bob := l.browser(t)
	tp := bob.login("/ui/login/corp?next=/ui/")
	if got := bob.post("/ui/tenant", url.Values{"choice": {l.tenants[0] + "/reader"}}, tp); got.code != http.StatusOK {
		t.Fatalf("pick a tenant: %d", got.code)
	}
	if p := bob.get(uiOrigin + "/ui/secrets"); p.code != http.StatusForbidden || strings.Contains(p.body, `href="/ui/secrets"`) {
		t.Errorf("a viewer's secrets: %d %s", p.code, p.body)
	}
}

var oncePre = regexp.MustCompile(`<pre id="once-value" class="mono">([^<]+)</pre>`)

// UI-T4 and UI-T6 for a tenant's admin and the platform administrator:
// webhooks (the secret shown once, rotated, tested, disabled, deleted),
// service accounts and their keys (shown once, revoked), entitlements and
// settings; the tenants, created, suspended and given quotas; everyone's
// sessions, one ended.
func TestUIAdmin(t *testing.T) {
	l := setupUI(t)
	l.corp.Set("alice", "2", time.Hour)
	b := l.browser(t)
	b.login("/ui/login/corp?next=/ui/")
	var seen []page
	get := func(path string) page { p := b.get(uiOrigin + path); seen = append(seen, p); return p }

	// webhooks
	hooks := get("/ui/webhooks")
	p := b.post("/ui/webhooks", url.Values{"name": {"h1"}, "url": {"https://localhost:1/hook"}, "events": {"job.failed"}}, hooks)
	secret := oncePre.FindStringSubmatch(p.body)
	if p.code != http.StatusOK || secret == nil || !strings.HasPrefix(secret[1], "whsec_") || p.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("webhook create: %d %s", p.code, p.body)
	}
	hook := get("/ui/webhooks/h1")
	if !strings.Contains(hook.body, "https://localhost:1/hook") || !strings.Contains(hook.body, `value="job.failed" checked`) {
		t.Errorf("the webhook: %s", hook.body)
	}
	rotated := oncePre.FindStringSubmatch(b.post("/ui/webhooks/h1/rotate", url.Values{}, hook).body)
	if rotated == nil || rotated[1] == secret[1] {
		t.Errorf("rotate: %v", rotated)
	}
	if p := b.post("/ui/webhooks/h1/test", url.Values{}, hook); p.code != http.StatusOK || !strings.Contains(p.body, "The test failed") {
		t.Errorf("test: %d %s", p.code, p.body)
	}
	for _, a := range []string{"events", "disable"} {
		if p := b.post("/ui/webhooks/h1/"+a, url.Values{"events": {"job.succeeded", "job.failed"}}, hook); p.code != http.StatusOK {
			t.Errorf("%s: %d %s", a, p.code, p.body)
		}
	}
	if hook = get("/ui/webhooks/h1"); !strings.Contains(hook.body, "/ui/webhooks/h1/enable") || !strings.Contains(hook.body, `value="job.succeeded" checked`) {
		t.Errorf("after the events and disable: %s", hook.body)
	}
	if p := b.post("/ui/webhooks/h1/delete", url.Values{}, hook); p.code != http.StatusOK || strings.Contains(get("/ui/webhooks").body, "/ui/webhooks/h1") {
		t.Errorf("delete: %d", p.code)
	}

	// service accounts and keys
	accts := get("/ui/accounts")
	if p := b.post("/ui/accounts", url.Values{"name": {"bot"}, "role": {"operator"}}, accts); p.header.Get("HX-Redirect") != "/ui/accounts/bot" {
		t.Fatalf("account create: %d %s", p.code, p.body)
	}
	acct := get("/ui/accounts/bot")
	key := oncePre.FindStringSubmatch(b.post("/ui/accounts/bot/key", url.Values{"days": {"7"}}, acct).body)
	if key == nil || !strings.HasPrefix(key[1], "veho_") {
		t.Fatalf("key: %v", key)
	}
	acct = get("/ui/accounts/bot")
	revoke := regexp.MustCompile(`hx-post="(/ui/keys/[a-z0-9]+/revoke\?account=bot)"`).FindStringSubmatch(acct.body)
	if revoke == nil {
		t.Fatalf("no revoke: %s", acct.body)
	}
	if p := b.post(revoke[1], url.Values{}, acct); p.header.Get("HX-Redirect") != "/ui/accounts/bot" {
		t.Errorf("revoke: %d %s", p.code, p.body)
	}
	for _, a := range []string{"disable", "delete"} {
		if p := b.post("/ui/accounts/bot/"+a, url.Values{}, acct); p.code != http.StatusOK {
			t.Errorf("%s: %d %s", a, p.code, p.body)
		}
	}
	if p := b.post("/ui/accounts/bot/key", url.Values{"days": {"x"}}, acct); p.code != http.StatusUnprocessableEntity {
		t.Errorf("a lifetime of x days: %d", p.code)
	}

	// entitlements and settings
	ents := get("/ui/entitlements")
	if p := b.post("/ui/entitlements", url.Values{"kind": {"oidc"}, "issuer": {l.corp.URL}, "subject": {"carol"}, "role": {"reader"}}, ents); p.code != http.StatusOK {
		t.Fatalf("entitlement create: %d %s", p.code, p.body)
	}
	ents = get("/ui/entitlements")
	del := regexp.MustCompile(`<td class="mono">carol</td>.*?hx-post="(/ui/entitlements/[^"]+/delete)"`).FindStringSubmatch(strings.ReplaceAll(ents.body, "\n", " "))
	if del == nil {
		t.Fatalf("carol's entitlement: %s", ents.body)
	}
	if p := b.post(del[1], url.Values{}, ents); p.code != http.StatusOK || strings.Contains(get("/ui/entitlements").body, ">carol<") {
		t.Errorf("entitlement delete: %d", p.code)
	}
	// roles: one of the tenant's own, from the matrix, then offered to entitlements
	rs := get("/ui/roles/new")
	if !strings.Contains(rs.body, `name="p:job.cancel"`) || strings.Contains(rs.body, `name="p:tenant.create"`) {
		t.Errorf("the matrix: %s", rs.body)
	}
	if p := b.post("/ui/roles", url.Values{"name": {"triage"}, "p:job.read": {"tenant"}, "p:job.cancel": {"tenant"}}, rs); p.code != http.StatusOK {
		t.Fatalf("role create: %d %s", p.code, p.body)
	}
	if tr := get("/ui/roles/triage"); !strings.Contains(tr.body, `name="p:job.read" value="tenant" checked`) ||
		strings.Contains(tr.body, `name="p:job.cancel" value="granted"`) { // granted is no rung of cancel
		t.Errorf("the role triage: %s", tr.body)
	}
	if p := b.post("/ui/roles", url.Values{"name": {"bad"}, "p:job.cancel": {"granted"}}, rs); p.code == http.StatusOK && p.header.Get("HX-Redirect") != "" {
		t.Errorf("job.cancel:granted accepted")
	}
	if !strings.Contains(get("/ui/entitlements").body, `value="triage"`) {
		t.Error("triage is not offered to entitlements")
	}
	if p := b.post("/ui/roles/triage/delete", url.Values{}, rs); p.code != http.StatusOK || strings.Contains(get("/ui/roles").body, ">triage<") {
		t.Errorf("role delete: %d", p.code)
	}
	set := get("/ui/settings")
	if p := b.post("/ui/settings", url.Values{"inline_policies": {"none"}}, set); p.code != http.StatusOK || !strings.Contains(get("/ui/settings").body, "<option selected>none</option>") {
		t.Errorf("settings: %d %s", p.code, p.body)
	}
	for _, s := range seen {
		for _, v := range []string{secret[1], rotated[1], key[1]} {
			if strings.Contains(s.body, v) {
				t.Errorf("%s shows a credential shown once", s.url)
			}
		}
	}

	// the platform administrator
	be := &BootstrapEntitlementCommand{dbOptions: dbOptions{DSNEnv: "VEHO_TEST_DATABASE_URL"}, auditOptions: auditOptions{auditor: &audit.Recorder{}},
		Kind: "oidc", Issuer: l.corp.URL, Subject: "root", PlatformAdmin: true}
	_ = stdout(t, func() error { return be.Execute(nil) })
	l.corp.Set("root", "2", time.Hour)
	root := l.browser(t)
	home := root.login("/ui/login/corp?next=/ui/tenants")
	if home.url.Path != "/ui/tenants" || !strings.Contains(home.body, l.tenants[0]) || strings.Contains(home.body, `href="/ui/jobs"`) {
		t.Fatalf("the platform's home: %s %s", home.url, home.body)
	}
	name := "ui-new-" + uuid.New().String()[:6]
	p = root.post("/ui/tenants", url.Values{"name": {name}}, home)
	if p.code != http.StatusOK || !strings.HasPrefix(p.header.Get("HX-Redirect"), "/ui/tenants/") {
		t.Fatalf("tenant create: %d %s", p.code, p.body)
	}
	tp := root.get(uiOrigin + p.header.Get("HX-Redirect"))
	if p := root.post(p.header.Get("HX-Redirect"), url.Values{"state": {"suspended"}, "max_destinations": {"4"}, "min_retry_initial": {"1500ms"}}, tp); p.code != http.StatusOK {
		t.Fatalf("tenant update: %d %s", p.code, p.body)
	}
	if tp = root.get(uiOrigin + p.header.Get("HX-Redirect")); !strings.Contains(tp.body, "<option selected>suspended</option>") ||
		!strings.Contains(tp.body, `name="max_destinations" inputmode="numeric" value="4"`) || !strings.Contains(tp.body, `value="1.5s"`) {
		t.Errorf("the tenant updated: %s", tp.body)
	}
	if p := root.post(p.header.Get("HX-Redirect"), url.Values{"max_destinations": {"0"}}, tp); p.code != http.StatusUnprocessableEntity {
		t.Errorf("a quota of 0: %d", p.code)
	}

	// everyone's sessions; alice's ended, she signs in again
	ss := root.get(uiOrigin + "/ui/sessions")
	aliceRow := regexp.MustCompile(`<td class="mono">oidc:[^<]*#alice</td>.*?hx-post="(/ui/sessions/[0-9a-f]+/end)"`).FindStringSubmatch(strings.ReplaceAll(ss.body, "\n", " "))
	if aliceRow == nil {
		t.Fatalf("everyone's sessions: %s", ss.body)
	}
	if p := root.post(aliceRow[1], url.Values{}, ss); p.code != http.StatusOK || p.header.Get("HX-Redirect") != "/ui/sessions" {
		t.Errorf("end alice's: %d %s", p.code, p.body)
	}
	b.stop = func(r *http.Request) bool { return r.URL.Path == "/ui/login" }
	if p := b.get(uiOrigin + "/ui/jobs"); p.code != http.StatusSeeOther {
		t.Errorf("alice after her session ended: %d", p.code)
	}
	// alice's own sessions page is hers only; she may not end root's
	b.stop = nil
	l.corp.Set("alice", "2", time.Hour) // the test issuer signs in one subject at a time
	b.login("/ui/login/corp?next=/ui/sessions")
	mine := b.get(uiOrigin + "/ui/sessions")
	if strings.Contains(mine.body, "#root") || strings.Contains(mine.body, "Person") {
		t.Errorf("alice sees others' sessions: %s", mine.body)
	}
	rootID := regexp.MustCompile(`<td class="mono">oidc:[^<]*#root</td>.*?hx-post="(/ui/sessions/[0-9a-f]+/end)"`).FindStringSubmatch(strings.ReplaceAll(root.get(uiOrigin+"/ui/sessions").body, "\n", " "))
	if rootID == nil {
		t.Fatal("root's session not listed")
	}
	if p := b.post(rootID[1], url.Values{}, mine); p.code != http.StatusNotFound {
		t.Errorf("alice ends root's session: %d", p.code)
	}
}
