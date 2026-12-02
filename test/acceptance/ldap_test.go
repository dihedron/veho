//go:build acceptance

package acceptance

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/test/labtest"
	"github.com/go-ldap/ldap/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// ldapLab is the lab's OpenLDAP (lab.sh ldap up), the directory "dir" of the
// nodes.
func ldapLab(t *testing.T) (base string, passwords map[string]string) {
	t.Helper()
	if os.Getenv("VEHO_TEST_LAB_LDAP_URL") == "" {
		t.Skip("no OpenLDAP: test/lab/lab.sh ldap up, then lab.sh acceptance")
	}
	passwords = map[string]string{}
	for _, u := range []string{"alice", "bob", "carol"} {
		passwords[u] = os.Getenv("VEHO_TEST_LAB_LDAP_" + strings.ToUpper(u))
	}
	return os.Getenv("VEHO_TEST_LAB_LDAP_BASE"), passwords
}

// with is ctx carrying token, in tenant.
func with(token, tenant string) context.Context {
	return metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+token, "x-veho-tenant", tenant)
}

// SM-T2 in the lab (veho-deployment-modes.md §9): bob, of the group
// auditors, signs in to the directory through the CLI on each of the six
// nodes; a token of veho-a1 serves on veho-c2; out of the group, the next
// re-check takes his access in the tenant, on any node; alice signs in to the
// Web UI on veho-a1 and goes on on veho-c1.
func TestLDAPLab(t *testing.T) {
	base, pw := ldapLab(t)
	l := labtest.New(t)
	tn := l.Tenant()
	l.Bootstrap("entitlement", "--kind", "ldap", "--issuer", "dir", "--group", "auditors", "--tenant", tn.Name, "--role", "reader")
	l.Bootstrap("entitlement", "--kind", "ldap", "--issuer", "dir", "--group", "storage-admins", "--tenant", tn.Name, "--role", "tenant-admin")

	// the CLI, on every node
	for _, node := range l.Nodes() {
		env := append(os.Environ(), "XDG_CONFIG_HOME="+t.TempDir(), "VEHO_API_URL="+l.URL(node), "VEHO_CA_FILE="+os.Getenv("VEHO_TEST_LAB_CA"),
			"VEHO_TENANT="+tn.Name, "VEHO_TOKEN=")
		run := func(stdin string, args ...string) (string, error) {
			cmd := exec.Command(l.Veho(), args...) //nolint:gosec // the lab's build
			cmd.Env, cmd.Stdin = env, strings.NewReader(stdin)
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
		if out, err := run("bob\nnot bob's password\n", "auth", "login", "--issuer", "dir"); err == nil {
			t.Errorf("%s: a wrong password signs in: %s", node, out)
		}
		if out, err := run("bob\n"+pw["bob"]+"\n", "auth", "login", "--issuer", "dir"); err != nil {
			t.Fatalf("%s: auth login: %v: %s", node, err, out)
		}
		if out, err := run("", "auth", "status"); err != nil || !strings.Contains(out, "ldap:dir#") {
			t.Errorf("%s: auth status: %v: %s", node, err, out)
		}
		if out, err := run("", "job", "list"); err != nil {
			t.Errorf("%s: job list as a reader: %v: %s", node, err, out)
		}
		if out, err := run("", "auth", "logout"); err != nil {
			t.Errorf("%s: auth logout: %v: %s", node, err, out)
		}
	}

	// a token of veho-a1 on veho-c2, the shared table
	resp, err := vehov1.NewAuthServiceClient(l.Conn("veho-a1")).PasswordLogin(context.Background(),
		&vehov1.PasswordLoginRequest{Issuer: "dir", Username: "bob", Password: pw["bob"]})
	if err != nil {
		t.Fatalf("bob's sign-in on veho-a1: %v", err)
	}
	token := resp.GetAccessToken()
	jobsC2 := vehov1.NewJobServiceClient(l.Conn("veho-c2"))
	if _, err := jobsC2.ListJobs(with(token, tn.Name), &vehov1.ListJobsRequest{}); err != nil {
		t.Errorf("veho-a1's token on veho-c2: %v", err)
	}

	// the re-check: bob out of auditors, his token older than 5 minutes
	admin := ldapAdmin(t, l, base)
	group := "cn=auditors,ou=groups," + base
	remove := ldap.NewModifyRequest(group, nil)
	remove.Delete("member", []string{"uid=bob,ou=people," + base})
	if err := admin.Modify(remove); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		back := ldap.NewModifyRequest(group, nil)
		back.Add("member", []string{"uid=bob,ou=people," + base})
		if err := admin.Modify(back); err != nil {
			t.Errorf("bob back in auditors: %v", err)
		}
	})
	if _, err := l.DB().Exec(context.Background(), "update veho.password_tokens set checked_at = now() - interval '10 minutes' where issuer = 'dir' and username = 'bob'"); err != nil {
		t.Fatal(err)
	}
	jobsB1 := vehov1.NewJobServiceClient(l.Conn("veho-b1"))
	if _, err := jobsB1.ListJobs(with(token, tn.Name), &vehov1.ListJobsRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("out of the group, on veho-b1: %v", err)
	}
	if _, err := jobsC2.ListJobs(with(token, tn.Name), &vehov1.ListJobsRequest{}); status.Code(err) != codes.PermissionDenied {
		t.Errorf("out of the group, on veho-c2: %v", err)
	}

	// the Web UI: alice on veho-a1, then veho-c1
	a1, c1 := l.URL("veho-a1"), l.URL("veho-c1")
	b := labtest.NewTab(t)
	b.Do(chromedp.Navigate(a1 + "/ui/login/dir?next=/ui/"))
	b.WaitFor(`!!document.querySelector('form[action="/ui/login/dir"] input[name="password"]')`, 30*time.Second)
	b.Set(`input[name="username"]`, "alice")
	b.Set(`input[name="password"]`, pw["alice"])
	b.Do(chromedp.Click(chromedp.CSS(`form[action="/ui/login/dir"] button[type="submit"]`)))
	enter(t, b, tn.Name, "Dashboard")
	if got := b.Eval(`document.querySelector(".user-summary") ? document.querySelector(".user-summary").textContent.trim() : ""`); got != "alice" {
		t.Errorf("the header names %q, not alice", got)
	}
	b.Clean("the dashboard of a directory's person")
	b.Do(chromedp.Navigate(c1 + "/ui/jobs"))
	b.WaitFor(`document.querySelector("h1") && document.querySelector("h1").textContent === "Jobs"`, 30*time.Second)
	if got := b.Eval(`String(!!document.querySelector('a[href="/ui/password"]'))`); got != "false" {
		t.Error("a directory's person is offered a change of password")
	}
	b.Eval(`(() => { document.querySelector('button[hx-post="/ui/logout"]').click(); return ""; })()`)
	b.WaitFor(`location.pathname.startsWith("/ui/login")`, 30*time.Second)
}

// ldapAdmin is the lab directory's administrator, through its published
// port.
func ldapAdmin(t *testing.T, l *labtest.Lab, base string) *ldap.Conn {
	t.Helper()
	c, err := ldap.DialURL(os.Getenv("VEHO_TEST_LAB_LDAP_URL"), ldap.DialWithTLSConfig(&tls.Config{RootCAs: l.CA(), MinVersion: tls.VersionTLS12}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Bind(fmt.Sprintf("cn=admin,%s", base), os.Getenv("VEHO_TEST_LAB_LDAP_ADMIN_PASSWORD")); err != nil {
		t.Fatal(err)
	}
	return c
}
