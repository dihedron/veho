package engine

import (
	"context"
	"errors"
	"fmt"
	"time"
	"uuid"

	"github.com/dihedron/veho/internal/authz"
	"github.com/dihedron/veho/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Role is a tenant's own role (veho-authentication.md §3.4).
type Role struct {
	Name        string
	Permissions []string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// role checks a role's permissions against the catalogue.
func role(name string, perms []string) (authz.Role, error) {
	r, err := authz.New(name, perms)
	if _, builtin := authz.Builtin(name); builtin {
		return authz.Role{}, fmt.Errorf("role %q is built in: %w", name, ErrConflict)
	}
	if err != nil {
		return authz.Role{}, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return r, nil
}

const roleColumns = "name, permissions, created_at, updated_at"

// CreateRole defines a role of the tenant; allow vets it against its
// author, in the transaction.
func (e *Engine) CreateRole(ctx context.Context, tenant uuid.UUID, name string, perms []string, allow func(authz.Role) error) (Role, error) {
	var out Role
	err := func() error {
		r, err := role(name, perms)
		if err != nil {
			return err
		}
		if err := allow(r); err != nil {
			return err
		}
		return store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `insert into veho.roles (tenant_id, name, permissions) values (veho.current_tenant(), $1, $2)
				returning `+roleColumns, name, r.Strings())
			if err != nil {
				return err
			}
			out, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Role])
			if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "23505" {
				return fmt.Errorf("role %q: %w", name, ErrConflict)
			}
			return err
		})
	}()
	e.emitAdmin(ctx, "ROLE_CREATE", &tenant, "role", name, err, map[string]any{"permissions": perms})
	if err != nil {
		return Role{}, fmt.Errorf("engine: create role: %w", err)
	}
	return out, nil
}

// UpdateRole replaces the permissions of a role of the tenant; allow vets
// the change from the old role to the new one against its author, with the
// role's row locked.
func (e *Engine) UpdateRole(ctx context.Context, tenant uuid.UUID, name string, perms []string, allow func(old, new authz.Role) error) (Role, error) {
	var (
		out Role
		was []string
	)
	err := func() error {
		r, err := role(name, perms)
		if err != nil {
			return err
		}
		return store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
			err := tx.QueryRow(ctx, "select permissions from veho.roles where name = $1 for update", name).Scan(&was)
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("role %q: %w", name, ErrNotFound)
			}
			if err != nil {
				return err
			}
			if err := allow(authz.Stored(name, was), r); err != nil {
				return err
			}
			if !r.WorkloadSafe() {
				var patterned bool
				if err := tx.QueryRow(ctx, "select exists (select 1 from veho.entitlements where subject_pattern is not null and $1 = any (roles))", name).Scan(&patterned); err != nil {
					return err
				}
				if patterned {
					return fmt.Errorf("role %q: a pattern names it, and it would no longer be workload-safe: %w", name, ErrInUse)
				}
			}
			rows, err := tx.Query(ctx, "update veho.roles set permissions = $2, updated_at = now() where name = $1 returning "+roleColumns, name, r.Strings())
			if err != nil {
				return err
			}
			out, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Role])
			return err
		})
	}()
	e.emitAdmin(ctx, "ROLE_UPDATE", &tenant, "role", name, err, map[string]any{"before": was, "after": perms})
	if err != nil {
		return Role{}, fmt.Errorf("engine: update role: %w", err)
	}
	return out, nil
}

// tenantRole is a role that the tenant's entitlements may name: built in,
// or the tenant's own.
func tenantRole(ctx context.Context, tx pgx.Tx, name string) (authz.Role, error) {
	if r, ok := authz.Builtin(name); ok {
		return r, nil
	}
	var perms []string
	// locked as check_roles does, so that an update waits and then sees the
	// entitlement
	err := tx.QueryRow(ctx, "select permissions from veho.roles where name = $1 for key share", name).Scan(&perms)
	if errors.Is(err, pgx.ErrNoRows) {
		return authz.Role{}, fmt.Errorf("%w: no role %q in the tenant", ErrInvalid, name)
	}
	if err != nil {
		return authz.Role{}, err
	}
	return authz.Stored(name, perms), nil
}

// GetRole returns a role of the tenant.
func (e *Engine) GetRole(ctx context.Context, tenant uuid.UUID, name string) (Role, error) {
	var out Role
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "select "+roleColumns+" from veho.roles where name = $1", name)
		if err != nil {
			return err
		}
		out, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Role])
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("role %q: %w", name, ErrNotFound)
		}
		return err
	})
	if err != nil {
		return Role{}, fmt.Errorf("engine: role: %w", err)
	}
	return out, nil
}

// ListRoles returns the tenant's own roles, by name.
func (e *Engine) ListRoles(ctx context.Context, tenant uuid.UUID) ([]Role, error) {
	var out []Role
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "select "+roleColumns+" from veho.roles order by name")
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[Role])
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("engine: list roles: %w", err)
	}
	return out, nil
}

// DeleteRole deletes a role of the tenant that no entitlement or service
// account names (ErrInUse otherwise). allow vets the deletion of the role
// against its author, as the removal of all its permissions.
func (e *Engine) DeleteRole(ctx context.Context, tenant uuid.UUID, name string, allow func(old authz.Role) error) error {
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		// the row lock waits for the entitlements being created with it
		// (check_roles), which then count below
		var was []string
		err := tx.QueryRow(ctx, "select permissions from veho.roles where name = $1 for update", name).Scan(&was)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("role %q: %w", name, ErrNotFound)
		}
		if err != nil {
			return err
		}
		if err := allow(authz.Stored(name, was)); err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from veho.entitlements where $1 = any (roles))
			or exists (select 1 from veho.service_accounts where role = $1)`, name).Scan(&used); err != nil {
			return err
		}
		if used {
			return fmt.Errorf("role %q: an entitlement or a service account names it: %w", name, ErrInUse)
		}
		_, err = tx.Exec(ctx, "delete from veho.roles where name = $1", name)
		return err
	})
	e.emitAdmin(ctx, "ROLE_DELETE", &tenant, "role", name, err, nil)
	if err != nil {
		return fmt.Errorf("engine: delete role: %w", err)
	}
	return nil
}
