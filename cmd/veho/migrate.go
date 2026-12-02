package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/dihedron/veho/internal/store/migrate"
	"github.com/dihedron/veho/migrations"
)

// MigrateCommand is "veho migrate" (.specs/veho-store.md §5): it applies the
// migrations that are not yet applied, as veho_migrator. The DSN comes from
// the environment, never from the command line, where it would show in the
// process list.
type MigrateCommand struct {
	dbOptions
	// Development marks the database as a development one, for good; on an
	// empty database only (veho-deployment-modes.md §3).
	Development bool `long:"development" description:"Mark a new, empty database as a development one, for good (mode: development)"`
}

// Execute applies what is missing and prints each migration it applied.
func (cmd *MigrateCommand) Execute([]string) error {
	ctx := context.Background()
	conn, err := cmd.connect(ctx, "migrate")
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	if cmd.Development {
		var applied bool
		if err := conn.QueryRow(ctx, `select exists (select 1 from pg_tables where schemaname = 'veho' and tablename = 'schema_migrations')`).Scan(&applied); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
		if applied {
			return errors.New("migrate: --development marks an empty database only; this one has a schema already")
		}
	}
	done, err := migrate.Apply(ctx, conn, migrations.FS)
	for _, name := range done {
		fmt.Println("applied", name)
	}
	if err != nil {
		slog.Error("migration failed", "error", err)
		return fmt.Errorf("migrate: %w", err)
	}
	if cmd.Development {
		if _, err := conn.Exec(ctx, "insert into veho.deployment (mode) values ('development')"); err != nil {
			return fmt.Errorf("migrate: mark the database: %w", err)
		}
		fmt.Println("marked as a development database, for good")
	}
	if len(done) == 0 {
		fmt.Println("the database is up to date")
	}
	return nil
}
