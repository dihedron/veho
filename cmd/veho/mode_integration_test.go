//go:build integration

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dihedron/veho/internal/store"
)

// DM-T1, SM-T1, SM-T6: migrate --development refuses a database that has a
// schema; serve refuses development on an unmarked database, and a second
// live executor in a mode of one node, but not in full.
func TestModeGuards(t *testing.T) {
	if os.Getenv("VEHO_TEST_DATABASE_URL") == "" {
		t.Skip("VEHO_TEST_DATABASE_URL is not set: run with test/lab/lab.sh test")
	}
	if err := (&MigrateCommand{dbOptions: dbOptions{DSNEnv: "VEHO_TEST_DATABASE_URL"}}).Execute(nil); err != nil {
		t.Fatal(err)
	}
	err := (&MigrateCommand{dbOptions: dbOptions{DSNEnv: "VEHO_TEST_DATABASE_URL"}, Development: true}).Execute(nil)
	if err == nil || !strings.Contains(err.Error(), "empty database only") {
		t.Errorf("migrate --development on a schema: %v", err)
	}
	ctx := context.Background()
	conn, err := store.Connect(ctx, os.Getenv("VEHO_TEST_DATABASE_URL"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	dir := t.TempDir()
	crt, key := selfSigned(t, dir)
	serve := func(mode string) error {
		cfg := filepath.Join(dir, mode+".yaml")
		if err := os.WriteFile(cfg, []byte("mode: "+mode+"\n"+standaloneChecks()+`
node: {id: test-mode, region: lab-a}
database:
  api: {dsn_env: VEHO_TEST_API_DATABASE_URL}
  worker: {dsn_env: VEHO_TEST_WORKER_DATABASE_URL}
  dbos: {dsn_env: VEHO_TEST_DBOS_DATABASE_URL}
secrets: {unwrap_key: "file:/nonexistent"}
audit: {sink: stderr}
metrics: {listen: "off"}
api: {listen: "127.0.0.1:18447", tls: {cert_file: "`+crt+`", key_file: "`+key+`"}}
`), 0o600); err != nil {
			t.Fatal(err)
		}
		return (&ServeCommand{Config: cfg}).run(ctx)
	}
	if err := serve("development"); err == nil || !strings.Contains(err.Error(), "needs a development database") {
		t.Errorf("development on an unmarked database: %v", err)
	}
	if _, err := conn.Exec(ctx, "insert into veho.executors (id, region, app_version) values ('test-mode-other', 'lab-a', 'test') on conflict (id) do update set last_seen = now()"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(context.Background(), "delete from veho.executors where id = 'test-mode-other'")
	})
	if err := serve("single"); err == nil || !strings.Contains(err.Error(), "runs one node") {
		t.Errorf("single with another live executor: %v", err)
	}
	// SM-T6: single grows into full on the same database, by configuration
	// alone: the second node is no longer refused (this one then stops at
	// its unwrap key, which the test does not give)
	if err := serve("full"); err == nil || strings.Contains(err.Error(), "runs one node") || strings.Contains(err.Error(), "development") ||
		!strings.Contains(err.Error(), "nonexistent") {
		t.Errorf("full with another live executor: %v", err)
	}
}
