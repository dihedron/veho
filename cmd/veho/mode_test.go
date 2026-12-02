package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dihedron/veho/internal/config"
)

// DM-T1, SM-T1: the database's mark against the mode, and one node.
func TestModeRefusal(t *testing.T) {
	for _, c := range []struct {
		mode   config.Mode
		marked bool
		others int
		want   string
	}{
		{config.ModeFull, false, 5, ""},
		{config.ModeSingle, false, 0, ""},
		{config.ModeDevelopment, true, 0, ""},
		{config.ModeFull, true, 0, "development one"},
		{config.ModeSingle, true, 0, "development one"},
		{config.ModeDevelopment, false, 0, "needs a development database"},
		{config.ModeSingle, false, 1, "runs one node"},
		{config.ModeDevelopment, true, 2, "runs one node"},
	} {
		err := modeRefusal(c.mode, c.marked, c.others)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s, marked %v, %d others: %v, want %q", c.mode, c.marked, c.others, err, c.want)
		}
	}
}

func TestPrintMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "veho.yaml")
	if err := os.WriteFile(path, []byte("mode: single\nnode: {id: a, region: b}\nsecrets: {unwrap_key: \"file:/k\"}\napi: {tls: {cert_file: /c, key_file: /k}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := printMode(&out, path); err != nil || out.String() != "Deployment mode: single\n" {
		t.Errorf("%q %v", out.String(), err)
	}
	if err := printMode(&out, filepath.Join(t.TempDir(), "none.yaml")); err == nil {
		t.Error("a missing file")
	}
}

// bootstrap localuser refuses before it touches a database.
func TestBootstrapLocalUserRefusals(t *testing.T) {
	for want, cmd := range map[string]*BootstrapLocalUserCommand{
		"--tenant and --role, or --platform-admin": {Tenant: "acme"},
		"or --platform-admin":                      {PlatformAdmin: true, Tenant: "acme", Roles: []string{"reader"}},
		"a username is":                            {PlatformAdmin: true},
	} {
		cmd.Args.Name = "Not A Name"
		if want != "a username is" {
			cmd.Args.Name = "ok"
		}
		if err := cmd.Execute(nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", want, err)
		}
	}
}
