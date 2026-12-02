//go:build integration

package ldapauth

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/dihedron/veho/internal/config"
)

// directory is the tests' OpenLDAP (test/ci/ldap.sh) at url.
func directory(t *testing.T, url string, startTLS bool) *Directory {
	t.Helper()
	if os.Getenv("VEHO_TEST_LDAP_URL") == "" {
		t.Skip("VEHO_TEST_LDAP_URL is not set: run test/ci/ldap.sh up")
	}
	d, err := New(config.LDAP{
		Name: "corp", URL: url, StartTLS: startTLS, CAFile: os.Getenv("VEHO_TEST_LDAP_CA"),
		BindDN: os.Getenv("VEHO_TEST_LDAP_BIND_DN"), BindPasswordFile: os.Getenv("VEHO_TEST_LDAP_BIND_PASSWORD_FILE"),
		UserBase: "dc=example,dc=org", UserFilter: "(&(objectClass=inetOrgPerson)(uid={username}))",
		IDAttribute: "entryUUID", GroupBase: "ou=groups,dc=example,dc=org", GroupFilter: "(member={dn})",
		GroupAttribute: "cn", Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// SM-T2, SM-T3: a sign-in over ldaps:// and StartTLS, the groups read; every
// refusal the same error.
func TestAuthenticate(t *testing.T) {
	for _, d := range []*Directory{directory(t, os.Getenv("VEHO_TEST_LDAP_URL"), false), directory(t, os.Getenv("VEHO_TEST_LDAP_STARTTLS_URL"), true)} {
		e, err := d.Authenticate("alice", "alice-password")
		if err != nil {
			t.Fatalf("%s: alice: %v", d.conf.URL, err)
		}
		if e.ID == "" || e.DN != "uid=alice,ou=people,dc=example,dc=org" || e.Username != "alice" || !slices.Equal(e.Groups, []string{"auditors", "storage-admins"}) {
			t.Errorf("alice: %+v", e)
		}
		for _, c := range [][2]string{
			{"alice", "wrong"}, {"nobody", "alice-password"}, {"alice", ""},
			{"twin", "twin-password"}, // two entries match: refused
			{"*", "alice-password"}, {"alice)(uid=*", "alice-password"},
		} {
			if _, err := d.Authenticate(c[0], c[1]); !errors.Is(err, ErrRefused) {
				t.Errorf("%s: %q: %v", d.conf.URL, c[0], err)
			}
		}
	}
}

// SM-T4's lookup: a person's entry and groups without a password; one gone.
func TestLookup(t *testing.T) {
	d := directory(t, os.Getenv("VEHO_TEST_LDAP_URL"), false)
	e, err := d.Lookup("bob")
	if err != nil || !slices.Equal(e.Groups, []string{"auditors"}) {
		t.Errorf("bob: %+v %v", e, err)
	}
	for _, u := range []string{"nobody", "twin"} {
		if _, err := d.Lookup(u); !errors.Is(err, ErrGone) {
			t.Errorf("%s: %v", u, err)
		}
	}
}

// SM-T5 and DM-9: a directory that cannot be reached, or whose certificate
// another CA signed, is an error, never a refusal.
func TestUnreachable(t *testing.T) {
	d := directory(t, "ldaps:"+"//127.0.0.1:1" /* a closed port; split, not a credential to secret scanners */, false)
	if _, err := d.Authenticate("alice", "alice-password"); err == nil || errors.Is(err, ErrRefused) {
		t.Errorf("unreachable: %v", err)
	}
	other := filepath.Join(t.TempDir(), "ca.crt")
	pem, _ := os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
	if len(pem) == 0 {
		t.Skip("no system CA bundle")
	}
	if err := os.WriteFile(other, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	d = directory(t, os.Getenv("VEHO_TEST_LDAP_URL"), false)
	d.conf.CAFile = other
	spoofed, err := New(d.conf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spoofed.Authenticate("alice", "alice-password"); err == nil || errors.Is(err, ErrRefused) {
		t.Errorf("an untrusted certificate: %v", err)
	}
}
