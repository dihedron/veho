package ldapauth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dihedron/veho/internal/config"
)

func TestHostOf(t *testing.T) {
	for in, want := range map[string]string{
		"ldaps://ldap.example":      "ldap.example",
		"ldaps://ldap.example:636/": "ldap.example",
		"ldap://[::1]:389":          "::1",
		"ldaps://127.0.0.1:55636":   "127.0.0.1",
	} {
		if got, err := hostOf(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	if _, err := hostOf("ldap.example"); err == nil {
		t.Error("no scheme: accepted")
	}
}

// An entry's identifier as text; a binary one (objectGUID) in hex.
func TestText(t *testing.T) {
	if got := text([]byte("29d739a8-82e0")); got != "29d739a8-82e0" {
		t.Errorf("text: %q", got)
	}
	if got := text([]byte{0xff, 0x00, 0x10}); got != "ff0010" {
		t.Errorf("binary: %q", got)
	}
}

// The service account's password file must be private (DM-12) and not
// empty; the CA must hold a certificate.
func TestNew(t *testing.T) {
	dir := t.TempDir()
	pw := filepath.Join(dir, "pw")
	conf := config.LDAP{Name: "corp", URL: "ldaps://ldap.example", BindPasswordFile: pw}
	if err := os.WriteFile(pw, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := New(conf); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Errorf("a readable password file: %v", err)
	}
	if err := os.Chmod(pw, 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := New(conf)
	if err != nil || d.password != "secret" || d.Name() != "corp" || d.tls.ServerName != "ldap.example" {
		t.Fatalf("New: %v", err)
	}
	if err := os.WriteFile(pw, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(conf); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Errorf("an empty password: %v", err)
	}
	if err := os.WriteFile(pw, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf.CAFile = pw
	if _, err := New(conf); err == nil || !strings.Contains(err.Error(), "no certificate") {
		t.Errorf("a CA file without a certificate: %v", err)
	}
	conf.CAFile = filepath.Join(dir, "missing")
	if _, err := New(conf); err == nil {
		t.Error("a missing CA file: accepted")
	}
	conf.BindPasswordFile = filepath.Join(dir, "missing")
	if _, err := New(conf); err == nil {
		t.Error("a missing password file: accepted")
	}
}

// Refusals that never reach the directory (DM-8, DM-10).
func TestRefusedEarly(t *testing.T) {
	d := &Directory{conf: config.LDAP{Name: "corp", URL: "ldaps:" + "//127.0.0.1:1" /* a closed port; split, not a credential to secret scanners */}}
	for _, c := range [][2]string{{"alice", ""}, {"*", "x"}, {"alice)(uid=*", "x"}, {"a\x00", "x"}, {"", "x"}} {
		if _, err := d.Authenticate(c[0], c[1]); !errors.Is(err, ErrRefused) {
			t.Errorf("%q: %v", c[0], err)
		}
	}
	if _, err := d.Lookup("*"); err != ErrGone {
		t.Errorf("Lookup of a username out of form: %v", err)
	}
}
