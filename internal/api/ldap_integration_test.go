//go:build integration

package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/internal/audit"
	"github.com/dihedron/veho/internal/authz"
	"github.com/dihedron/veho/internal/config"
	"github.com/dihedron/veho/internal/ldapauth"
	"github.com/dihedron/veho/internal/passauth"
	"github.com/go-ldap/ldap/v3"
	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
)

// testDirectory is the tests' OpenLDAP (test/ci/ldap.sh) as directory name,
// at url.
func testDirectory(t *testing.T, name, url string) *ldapauth.Directory {
	t.Helper()
	if os.Getenv("VEHO_TEST_LDAP_URL") == "" {
		t.Skip("VEHO_TEST_LDAP_URL is not set: run test/ci/ldap.sh up")
	}
	d, err := ldapauth.New(config.LDAP{
		Name: name, URL: url, CAFile: os.Getenv("VEHO_TEST_LDAP_CA"),
		BindDN: os.Getenv("VEHO_TEST_LDAP_BIND_DN"), BindPasswordFile: os.Getenv("VEHO_TEST_LDAP_BIND_PASSWORD_FILE"),
		UserBase: "dc=example,dc=org", UserFilter: "(&(objectClass=inetOrgPerson)(uid={username}))",
		IDAttribute: "entryUUID", GroupBase: "ou=groups,dc=example,dc=org", GroupFilter: "(member={dn})",
		GroupAttribute: "cn", Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// ldapAdmin is a connection to the tests' directory as its administrator,
// which the tests change.
func ldapAdmin(t *testing.T) *ldap.Conn {
	t.Helper()
	pem, err := os.ReadFile(os.Getenv("VEHO_TEST_LDAP_CA"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	c, err := ldap.DialURL(os.Getenv("VEHO_TEST_LDAP_URL"), ldap.DialWithTLSConfig(&tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	pw, err := os.ReadFile(os.Getenv("VEHO_TEST_LDAP_ADMIN_PASSWORD_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Bind("cn=admin,dc=example,dc=org", strings.TrimSpace(string(pw))); err != nil {
		t.Fatal(err)
	}
	return c
}

// SM-T2 to SM-T5 (veho-deployment-modes.md §9) in mode full: a person of the
// directory signs in, a group entitles; the refusals answer alike; the
// re-check follows the directory; a directory that cannot be reached keeps
// the tokens it issued.
func TestLDAPSignIn(t *testing.T) {
	d := testDirectory(t, "corp", os.Getenv("VEHO_TEST_LDAP_URL"))
	down := testDirectory(t, "down", "ldaps:"+"//127.0.0.1:1" /* a closed port; split, not a credential to secret scanners */)
	var logs bytes.Buffer
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	rec := &audit.Recorder{}
	gate := passauth.NewGate(4)
	gate.Address = passauth.Rate{PerSecond: 100, Burst: 100}
	f := setup(t, Options{Mode: "full", Audit: rec, PasswordGate: gate, Directories: []*ldapauth.Directory{d, down}})
	c := f.conn(t)
	ctx := context.Background()
	auth, who, jobs := vehov1.NewAuthServiceClient(c), vehov1.NewIdentityServiceClient(c), vehov1.NewJobServiceClient(c)
	var tenant string
	if err := f.migrator.QueryRow(ctx, "select name from veho.tenants where id = $1", f.a).Scan(&tenant); err != nil {
		t.Fatal(err)
	}

	// a person and a group of their own, in the directory
	admin := ldapAdmin(t)
	user, group, password := "p"+uuid.New().String()[:8], "g"+uuid.New().String()[:8], "canary-"+uuid.New().String()
	dn, gdn := "uid="+user+",ou=people,dc=example,dc=org", "cn="+group+",ou=groups,dc=example,dc=org"
	add := ldap.NewAddRequest(dn, nil)
	add.Attribute("objectClass", []string{"inetOrgPerson"})
	add.Attribute("uid", []string{user})
	add.Attribute("cn", []string{user})
	add.Attribute("sn", []string{user})
	add.Attribute("userPassword", []string{password})
	if err := admin.Add(add); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Del(ldap.NewDelRequest(dn, nil)) })
	add = ldap.NewAddRequest(gdn, nil)
	add.Attribute("objectClass", []string{"groupOfNames"})
	add.Attribute("cn", []string{group})
	add.Attribute("member", []string{dn})
	if err := admin.Add(add); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Del(ldap.NewDelRequest(gdn, nil)) })
	if _, err := f.migrator.Exec(ctx, `insert into veho.entitlements (tenant_id, kind, issuer, "group", roles) values ($1, 'ldap', 'corp', $2, $3)`,
		f.a, group, []string{authz.Reader}); err != nil {
		t.Fatal(err)
	}

	cfg, err := auth.GetConfig(ctx, &vehov1.GetConfigRequest{})
	if err != nil || cfg.GetMode() != "full" || !slices.Equal(cfg.GetPasswordIssuers(), []string{"corp", "down"}) {
		t.Errorf("GetConfig: %v %v", cfg, err)
	}

	// SM-T3: every refusal is the same answer
	for _, r := range []*vehov1.PasswordLoginRequest{
		{Issuer: "corp", Username: user, Password: "wrong"},
		{Issuer: "corp", Username: "nobody", Password: password},
		{Issuer: "corp", Username: user, Password: ""},
		{Issuer: "corp", Username: "twin", Password: "twin-password"},
		{Issuer: "corp", Username: user + ")(uid=*", Password: password},
		{Issuer: "corp", Username: "*", Password: password},
	} {
		_, err := auth.PasswordLogin(ctx, r)
		if code(err) != codes.Unauthenticated || !strings.Contains(err.Error(), "wrong username or password") {
			t.Errorf("%q: %v", r.GetUsername(), err)
		}
	}
	if _, err := auth.PasswordLogin(ctx, &vehov1.PasswordLoginRequest{Issuer: "local", Username: user, Password: password}); code(err) != codes.InvalidArgument {
		t.Errorf("local outside development: %v", err)
	}
	if _, err := auth.PasswordLogin(ctx, &vehov1.PasswordLoginRequest{Username: user, Password: password}); code(err) != codes.InvalidArgument {
		t.Errorf("no issuer among two: %v", err)
	}

	// SM-T2: the sign-in, the identity, the group's entitlement
	resp, err := auth.PasswordLogin(ctx, &vehov1.PasswordLoginRequest{Issuer: "corp", Username: user, Password: password})
	if err != nil || !strings.HasPrefix(resp.GetAccessToken(), "vehol_") || resp.GetMustChange() {
		t.Fatalf("sign-in: %v %v", resp, err)
	}
	token := resp.GetAccessToken()
	id, err := who.WhoAmI(bearer(token, ""), &vehov1.WhoAmIRequest{})
	if err != nil || id.GetKind() != "ldap" || id.GetIssuer() != "corp" || !strings.HasPrefix(id.GetName(), "ldap:corp#") ||
		!slices.Equal(id.GetGroups(), []string{group}) || len(id.GetTenants()) != 1 || id.GetTenants()[0].GetTenant() != tenant {
		t.Fatalf("WhoAmI: %v %v", id, err)
	}
	if _, err := jobs.ListJobs(bearer(token, tenant), &vehov1.ListJobsRequest{}); err != nil {
		t.Errorf("a reader lists the jobs: %v", err)
	}
	if _, err := auth.ChangePassword(bearer(token, ""), &vehov1.ChangePasswordRequest{CurrentPassword: password, NewPassword: "another password of the directory"}); code(err) != codes.InvalidArgument {
		t.Errorf("a directory's password changed here: %v", err)
	}
	age := func() {
		t.Helper()
		if _, err := f.migrator.Exec(ctx, "update veho.password_tokens set checked_at = now() - interval '10 minutes' where kind = 'ldap' and issuer = 'corp' and username = $1", user); err != nil {
			t.Fatal(err)
		}
	}

	// SM-T4: out of the group, the entitlement goes with the next re-check
	if err := admin.Modify(&ldap.ModifyRequest{DN: gdn, Changes: []ldap.Change{{Operation: ldap.ReplaceAttribute,
		Modification: ldap.PartialAttribute{Type: "member", Vals: []string{"uid=bob,ou=people,dc=example,dc=org"}}}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := jobs.ListJobs(bearer(token, tenant), &vehov1.ListJobsRequest{}); err != nil {
		t.Errorf("before the re-check: %v", err)
	}
	age()
	if _, err := jobs.ListJobs(bearer(token, tenant), &vehov1.ListJobsRequest{}); code(err) != codes.PermissionDenied {
		t.Errorf("out of the group: %v", err)
	}
	// the entry gone: the token ends
	if err := admin.Del(ldap.NewDelRequest(dn, nil)); err != nil {
		t.Fatal(err)
	}
	age()
	if _, err := who.WhoAmI(bearer(token, ""), &vehov1.WhoAmIRequest{}); code(err) != codes.Unauthenticated {
		t.Errorf("the entry gone: %v", err)
	}
	if !slices.ContainsFunc(rec.Events(), func(e audit.Event) bool { return e.Action == "LDAP_TOKEN_REVOKE" }) {
		t.Error("no LDAP_TOKEN_REVOKE audited")
	}

	// SM-T5: a directory that cannot be reached: the sign-in is unavailable,
	// a token it issued keeps working, and the log says so
	if _, err := auth.PasswordLogin(ctx, &vehov1.PasswordLoginRequest{Issuer: "down", Username: "bob", Password: "bob-password"}); code(err) != codes.Unavailable {
		t.Errorf("an unreachable directory: %v", err)
	}
	kept, sum, err := passauth.NewToken()
	if err != nil {
		t.Fatal(err)
	}
	subject := uuid.New().String()
	if _, err := f.migrator.Exec(ctx, "select veho.password_token_create($1, 'ldap', 'down', $2, 'bob', '{}', interval '1 hour')", sum, subject); err != nil {
		t.Fatal(err)
	}
	if _, err := f.migrator.Exec(ctx, "update veho.password_tokens set checked_at = now() - interval '10 minutes' where sha256 = $1", sum); err != nil {
		t.Fatal(err)
	}
	if id, err := who.WhoAmI(bearer(kept, ""), &vehov1.WhoAmIRequest{}); err != nil || id.GetSubject() != subject {
		t.Errorf("a token of an unreachable directory: %v %v", id, err)
	}
	if !strings.Contains(logs.String(), "cannot re-check a token") {
		t.Error("the log does not say that the directory cannot re-check")
	}
	// the logout revokes
	if _, err := auth.Logout(bearer(kept, ""), &vehov1.LogoutRequest{}); err != nil {
		t.Errorf("logout: %v", err)
	}
	if _, err := who.WhoAmI(bearer(kept, ""), &vehov1.WhoAmIRequest{}); code(err) != codes.Unauthenticated {
		t.Errorf("after the logout: %v", err)
	}

	// DM-6: the password is nowhere
	if strings.Contains(logs.String(), password) {
		t.Error("the password is in the log")
	}
	for _, e := range rec.Events() {
		if strings.Contains(fmt.Sprintf("%+v", e), password) {
			t.Errorf("the password is in an audit event: %+v", e)
		}
	}
}
