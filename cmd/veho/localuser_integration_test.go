//go:build integration

package main

import (
	"crypto/x509"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"uuid"

	"github.com/dihedron/veho/internal/audit"
)

// devDatabase points the tests' DSNs at the development database
// (VEHO_TEST_DEV_*), migrated and marked the first time.
func devDatabase(t *testing.T) {
	t.Helper()
	for _, role := range []string{"", "DBOS_", "API_", "WORKER_"} {
		v := os.Getenv("VEHO_TEST_DEV_" + role + "DATABASE_URL")
		if v == "" {
			t.Skip("VEHO_TEST_DEV_DATABASE_URL is not set: run with test/lab/lab.sh test or test/ci/postgres.sh")
		}
		t.Setenv("VEHO_TEST_"+role+"DATABASE_URL", v)
	}
	err := (&MigrateCommand{dbOptions: dbOptions{DSNEnv: "VEHO_TEST_DATABASE_URL"}, Development: true}).Execute(nil)
	if err != nil && !strings.Contains(err.Error(), "empty database only") {
		t.Fatal(err)
	}
}

// withStdin runs fn with input as standard input.
func withStdin(t *testing.T, input string, fn func() error) error {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = saved }()
	go func() { _, _ = w.WriteString(input); _ = w.Close() }()
	return fn()
}

// DM-T4: a node in development mode; the first platform administrator from
// bootstrap, then the CLI's sign-in by password, a local user's life, the
// forced change and the logout.
func TestLocalUsersCLI(t *testing.T) {
	devDatabase(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("VEHO_TOKEN", "")
	url, ca := nodeWith(t, "mode: development\n")
	admin, bob := "admin-"+uuid.New().String()[:8], "bob-"+uuid.New().String()[:8]
	bl := &BootstrapLocalUserCommand{dbOptions: dbOptions{DSNEnv: "VEHO_TEST_DATABASE_URL"}, auditOptions: auditOptions{auditor: &audit.Recorder{}}, PlatformAdmin: true}
	bl.Args.Name = admin
	password := stdout(t, func() error { return bl.Execute(nil) })
	if len(password) < 20 {
		t.Fatalf("the bootstrap password: %d characters", len(password))
	}
	c := &cli{t: t, url: url, ca: ca}
	login := &AuthLoginCommand{apiOptions: c.opts("")}
	if err := withStdin(t, admin+"\n"+password+"\n", func() error { return login.Execute(nil) }); err != nil {
		t.Fatalf("auth login: %v", err)
	}
	platform := func(o apiOptions) apiOptions { o.Tenant = "platform"; return o }
	create := &LocalUserCreateCommand{apiOptions: platform(c.opts("json")), passwordInput: passwordInput{Stdin: true}}
	create.Args.Name = bob
	if err := withStdin(t, "bob's first password\n", func() error { return create.Execute(nil) }); err != nil {
		t.Fatalf("localuser create: %v", err)
	}
	if out := c.must(&LocalUserListCommand{apiOptions: platform(c.opts(""))}); !strings.Contains(out, bob) {
		t.Errorf("localuser list: %s", out)
	}
	self := &LocalUserDeleteCommand{apiOptions: platform(c.opts(""))}
	self.Args.Name = admin
	if err := self.Execute(nil); err == nil || !strings.Contains(err.Error(), "yourself") {
		t.Errorf("deleting oneself: %v", err)
	}
	if err := (&LocalUserCreateCommand{apiOptions: platform(c.opts(""))}).Execute(nil); err == nil || !strings.Contains(err.Error(), "--password-file or --stdin") {
		t.Errorf("no password given: %v", err)
	}
	pwFile := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pwFile, []byte("bob's first password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []interface{ Execute([]string) error }{
		&LocalUserDisableCommand{apiOptions: platform(c.opts(""))}, &LocalUserEnableCommand{apiOptions: platform(c.opts(""))},
		&LocalUserSetPasswordCommand{apiOptions: platform(c.opts("")), passwordInput: passwordInput{PasswordFile: pwFile}},
	} {
		switch v := cmd.(type) {
		case *LocalUserDisableCommand:
			v.Args.Name = bob
		case *LocalUserEnableCommand:
			v.Args.Name = bob
		case *LocalUserSetPasswordCommand:
			v.Args.Name = bob
		}
		if err := cmd.Execute(nil); err != nil {
			t.Errorf("%T: %v", cmd, err)
		}
	}
	gone := &LocalUserCreateCommand{apiOptions: platform(c.opts("")), passwordInput: passwordInput{PasswordFile: pwFile}}
	gone.Args.Name = "carol-" + uuid.New().String()[:8]
	del := &LocalUserDeleteCommand{apiOptions: platform(c.opts(""))}
	del.Args.Name = gone.Args.Name
	if err := gone.Execute(nil); err != nil {
		t.Fatal(err)
	}
	if err := del.Execute(nil); err != nil {
		t.Errorf("localuser delete: %v", err)
	}
	if err := (&AuthLogoutCommand{apiOptions: c.opts("")}).Execute(nil); err != nil {
		t.Fatal(err)
	}

	// bob: the first sign-in asks for a new password
	login = &AuthLoginCommand{apiOptions: c.opts("")}
	if err := withStdin(t, bob+"\nbob's first password\nbob's second password\nbob's second password\n", func() error { return login.Execute(nil) }); err != nil {
		t.Fatalf("bob's first sign-in: %v", err)
	}
	if out := c.must(&AuthStatusCommand{apiOptions: c.opts("")}); !strings.Contains(out, "local:"+bob) || !strings.Contains(out, "login: local") {
		t.Errorf("auth status: %s", out)
	}
	if err := (&AuthLogoutCommand{apiOptions: c.opts("")}).Execute(nil); err != nil {
		t.Fatal(err)
	}
	login = &AuthLoginCommand{apiOptions: c.opts("")}
	if err := withStdin(t, bob+"\nbob's first password\n", func() error { return login.Execute(nil) }); err == nil {
		t.Error("the first password after the change")
	}
	if err := withStdin(t, bob+"\nbob's second password\n", func() error { return login.Execute(nil) }); err != nil {
		t.Errorf("the second password: %v", err)
	}
}

var preLoginRE = regexp.MustCompile(`name="prelogin" value="([^"]+)"`)

// DM-T4 in the Web UI: the banner, the form and its double-submit cookie, a
// wrong password, the first password's change, the local users' page.
func TestUILocalUsers(t *testing.T) {
	devDatabase(t)
	_, crt := nodeWith(t, "mode: development\nui: {enabled: true, external_origin: \""+uiOrigin+"\"}\n", `rate_limit: {principal_per_second: 500}`)
	l := &uiLab{origin: uiOrigin, roots: x509.NewCertPool()}
	pem, _ := os.ReadFile(crt)
	l.roots.AppendCertsFromPEM(pem)
	admin, bob := "admin-"+uuid.New().String()[:8], "bob-"+uuid.New().String()[:8]
	bl := &BootstrapLocalUserCommand{dbOptions: dbOptions{DSNEnv: "VEHO_TEST_DATABASE_URL"}, auditOptions: auditOptions{auditor: &audit.Recorder{}}, PlatformAdmin: true}
	bl.Args.Name = admin
	password := stdout(t, func() error { return bl.Execute(nil) })

	signIn := func(b *browser, user, pw string) page {
		t.Helper()
		form := b.get(uiOrigin + "/ui/login")
		m := preLoginRE.FindStringSubmatch(form.body)
		if !strings.HasSuffix(form.url.Path, "/ui/login/local") || m == nil || !strings.Contains(form.body, "Development mode") {
			t.Fatalf("the form: %s %s", form.url, form.body)
		}
		return b.do("POST", uiOrigin+"/ui/login/local", url.Values{"prelogin": {m[1]}, "username": {user}, "password": {pw}, "next": {"/ui/"}}, "Origin", uiOrigin)
	}
	b := l.browser(t)
	if p := signIn(b, admin, "not the password"); p.code != http.StatusUnauthorized || !strings.Contains(p.body, "Wrong username or password") {
		t.Errorf("a wrong password: %d", p.code)
	}
	if p := b.do("POST", uiOrigin+"/ui/login/local", url.Values{"prelogin": {"forged"}, "username": {admin}, "password": {password}}, "Origin", uiOrigin); p.code != http.StatusBadRequest {
		t.Errorf("no pre-login cookie: %d", p.code)
	}
	if p := signIn(b, admin, password); p.code != http.StatusOK {
		t.Fatalf("sign-in: %d %s", p.code, p.url)
	}
	users := b.get(uiOrigin + "/ui/localusers")
	if users.code != http.StatusOK || !strings.Contains(users.body, admin) || !strings.Contains(users.body, "Development mode") {
		t.Fatalf("the local users' page: %d %s", users.code, users.body)
	}
	if p := b.post("/ui/localusers", url.Values{"username": {bob}, "password": {"bob's first password"}}, users); p.code != http.StatusOK {
		t.Fatalf("create bob: %d %s", p.code, p.body)
	}
	if !strings.Contains(b.get(uiOrigin+"/ui/localusers").body, bob) {
		t.Error("bob is not listed")
	}

	// bob signs in, and must change the password first
	bb := l.browser(t)
	first := signIn(bb, bob, "bob's first password")
	if !strings.HasSuffix(first.url.Path, "/ui/password") {
		t.Fatalf("bob's first sign-in lands on %s", first.url)
	}
	if p := bb.get(uiOrigin + "/ui/jobs"); !strings.HasSuffix(p.url.Path, "/ui/password") {
		t.Errorf("a page before the change: %s", p.url)
	}
	if p := bb.post("/ui/password", url.Values{"current": {"bob's first password"}, "new": {"a"}, "again": {"b"}}, first); p.code != http.StatusUnprocessableEntity {
		t.Errorf("new passwords that differ: %d", p.code)
	}
	if p := bb.post("/ui/password", url.Values{"current": {"bob's first password"}, "new": {"bob's own password"}, "again": {"bob's own password"}}, first); p.code != http.StatusOK {
		t.Fatalf("the change: %d %s", p.code, p.body)
	}
	cb := l.browser(t)
	if p := signIn(cb, bob, "bob's first password"); p.code != http.StatusUnauthorized {
		t.Errorf("the first password after the change: %d", p.code)
	}
	signedIn := signIn(cb, bob, "bob's own password")
	if signedIn.code == http.StatusUnauthorized || strings.HasSuffix(signedIn.url.Path, "/ui/password") {
		t.Errorf("the new password: %d %s", signedIn.code, signedIn.url)
	}
	if signedIn.code != http.StatusForbidden || !strings.Contains(signedIn.body, "may not use veho") {
		t.Errorf("bob, of no tenant: %d", signedIn.code)
	}

	// the administrator's actions on bob
	users = b.get(uiOrigin + "/ui/localusers")
	for _, a := range []struct {
		path string
		form url.Values
	}{{"/ui/localusers/reset", url.Values{"username": {bob}, "password": {"a reset password"}}}, {"/ui/localusers/" + bob + "/disable", nil},
		{"/ui/localusers/" + bob + "/enable", nil}, {"/ui/localusers/" + bob + "/delete", nil}} {
		if p := b.post(a.path, a.form, users); p.code != http.StatusOK {
			t.Errorf("%s: %d %s", a.path, p.code, p.body)
		}
	}
	if p := b.post("/ui/localusers/"+bob+"/nope", nil, users); p.code != http.StatusNotFound {
		t.Errorf("an unknown action: %d", p.code)
	}
	if strings.Contains(b.get(uiOrigin+"/ui/localusers").body, bob) {
		t.Error("bob is still listed")
	}
	if p := b.post("/ui/logout", url.Values{}, b.get(uiOrigin+"/ui/localusers")); p.code != http.StatusOK {
		t.Errorf("sign out: %d", p.code)
	}
	if p := b.get(uiOrigin + "/ui/localusers"); !strings.Contains(p.url.Path, "/ui/login") {
		t.Errorf("after the sign-out: %s", p.url)
	}
}
