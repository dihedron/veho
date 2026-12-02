//go:build integration

package main

import (
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/dihedron/veho/internal/audit"
	"github.com/google/uuid"
)

// ldapConfig is api.ldap for the tests' OpenLDAP (test/ci/ldap.sh), as corp.
func ldapConfig(t *testing.T) string {
	t.Helper()
	if os.Getenv("VEHO_TEST_LDAP_URL") == "" {
		t.Skip("VEHO_TEST_LDAP_URL is not set: run test/ci/ldap.sh up")
	}
	return fmt.Sprintf(`ldap: [{name: corp, url: "%s", ca_file: "%s", bind_dn: "%s", bind_password_file: "%s",
    user_base: "dc=example,dc=org", user_filter: "(&(objectClass=inetOrgPerson)(uid={username}))", group_base: "ou=groups,dc=example,dc=org"}]`,
		os.Getenv("VEHO_TEST_LDAP_URL"), os.Getenv("VEHO_TEST_LDAP_CA"), os.Getenv("VEHO_TEST_LDAP_BIND_DN"), os.Getenv("VEHO_TEST_LDAP_BIND_PASSWORD_FILE"))
}

// SM-T2 through the CLI and the Web UI, on a node in mode single: bob signs
// in to the directory corp; his group auditors entitles him in a tenant.
func TestLDAPCLIAndUI(t *testing.T) {
	conf := ldapConfig(t)
	apiURL, crt := nodeWith(t, "mode: single\nui: {enabled: true, external_origin: \""+uiOrigin+"\"}\n", conf, `rate_limit: {principal_per_second: 500}`)
	tenant := "ldap-" + uuid.New().String()[:8]
	db := dbOptions{DSNEnv: "VEHO_TEST_DATABASE_URL"}
	bt := &BootstrapTenantCommand{dbOptions: db, auditOptions: auditOptions{auditor: &audit.Recorder{}}}
	bt.Args.Name = tenant
	_ = stdout(t, func() error { return bt.Execute(nil) })
	be := &BootstrapEntitlementCommand{dbOptions: db, auditOptions: auditOptions{auditor: &audit.Recorder{}}, Kind: "ldap", Issuer: "corp",
		Group: "auditors", Tenant: tenant, Roles: []string{"reader"}}
	_ = stdout(t, func() error { return be.Execute(nil) })

	// the CLI: the only sign-in offered, so no --issuer
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	c := &cli{t: t, url: apiURL, ca: crt}
	login := &AuthLoginCommand{apiOptions: c.opts("")}
	if err := withStdin(t, "bob\nwrong\n", func() error { return login.Execute(nil) }); err == nil {
		t.Error("a wrong password signs in")
	}
	if err := withStdin(t, "bob\nbob-password\n", func() error { return login.Execute(nil) }); err != nil {
		t.Fatalf("auth login: %v", err)
	}
	if out := c.must(&AuthStatusCommand{apiOptions: c.opts("")}); !strings.Contains(out, "ldap:corp#") || !strings.Contains(out, "login: corp") {
		t.Errorf("auth status: %s", out)
	}
	jobs := &JobListCommand{apiOptions: c.opts("")}
	jobs.Tenant = tenant
	if err := jobs.Execute(nil); err != nil {
		t.Errorf("job list as a reader: %v", err)
	}
	if err := (&AuthLogoutCommand{apiOptions: c.opts("")}).Execute(nil); err != nil {
		t.Errorf("auth logout: %v", err)
	}

	// the Web UI: the directory's form, then the tenant's pages
	l := &uiLab{origin: uiOrigin, roots: x509.NewCertPool()}
	pem, _ := os.ReadFile(crt)
	l.roots.AppendCertsFromPEM(pem)
	b := l.browser(t)
	form := b.get(uiOrigin + "/ui/login")
	m := preLoginRE.FindStringSubmatch(form.body)
	if !strings.HasSuffix(form.url.Path, "/ui/login/corp") || m == nil || !strings.Contains(form.body, "directory") || strings.Contains(form.body, "Development mode") {
		t.Fatalf("the form: %s %s", form.url, form.body)
	}
	signIn := func(pw string) page {
		return b.do("POST", uiOrigin+"/ui/login/corp", url.Values{"prelogin": {m[1]}, "username": {"bob"}, "password": {pw}, "next": {"/ui/jobs"}}, "Origin", uiOrigin)
	}
	if p := signIn("wrong"); p.code != http.StatusUnauthorized || !strings.Contains(p.body, "Wrong username or password") {
		t.Errorf("a wrong password: %d", p.code)
	}
	m = preLoginRE.FindStringSubmatch(b.get(uiOrigin + "/ui/login/corp").body)
	p := signIn("bob-password")
	if p.code == http.StatusOK && strings.HasPrefix(p.url.Path, "/ui/tenant") {
		// auditors entitles bob in the tenants of earlier runs too
		if got := b.post("/ui/tenant", url.Values{"choice": {tenant + "/reader"}}, p); got.code != http.StatusOK {
			t.Fatalf("the tenant's choice: %d", got.code)
		}
		p = b.get(uiOrigin + "/ui/jobs")
	}
	if p.code != http.StatusOK || !strings.HasSuffix(p.url.Path, "/ui/jobs") || !strings.Contains(p.body, ">bob<") {
		t.Fatalf("sign-in: %d %s", p.code, p.url)
	}
	if strings.Contains(p.body, "/ui/password") {
		t.Error("a directory's person is offered a change of password")
	}
	if out := b.post("/ui/logout", url.Values{}, p); out.code != http.StatusOK {
		t.Errorf("sign out: %d", out.code)
	}
}
