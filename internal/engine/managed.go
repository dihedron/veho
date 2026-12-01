package engine

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
	"uuid"

	"github.com/dihedron/veho/internal/authz"
	"github.com/dihedron/veho/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ManagedAccess is what an integrator keeps in step with one of its
// bindings (veho-authentication.md §9): an entitlement of a pattern with the
// role submitter, and its grants on one policy.
type ManagedAccess struct {
	ExternalRef   string
	Owner         string
	TrustDomain   string
	Pattern       string
	Policy        string
	Permissions   []string
	Suspended     bool
	EntitlementID uuid.UUID
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

var validExternalRef = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

const managedColumns = `m.external_ref, m.owner, m.trust_domain, m.pattern, m.policy, m.permissions, m.suspended_at is not null,
	(select e.id from veho.entitlements e where e.managed_access_id = m.id), m.created_at, m.updated_at`

func scanManaged(row pgx.Row) (ManagedAccess, error) {
	var m ManagedAccess
	var ent *uuid.UUID
	err := row.Scan(&m.ExternalRef, &m.Owner, &m.TrustDomain, &m.Pattern, &m.Policy, &m.Permissions, &m.Suspended, &ent, &m.CreatedAt, &m.UpdatedAt)
	if ent != nil {
		m.EntitlementID = *ent
	}
	return m, err
}

// PutManagedAccess creates or replaces the access m.ExternalRef of owner;
// the same access again changes nothing (changed is false), and a suspended
// one stays suspended.
func (e *Engine) PutManagedAccess(ctx context.Context, tenant uuid.UUID, owner string, m ManagedAccess) (ManagedAccess, bool, error) {
	var (
		out     ManagedAccess
		changed bool
	)
	perms := slices.Compact(slices.Sorted(slices.Values(m.Permissions)))
	err := func() error {
		if !validExternalRef.MatchString(m.ExternalRef) || m.TrustDomain == "" || m.Policy == "" || len(perms) == 0 ||
			slices.ContainsFunc(perms, func(p string) bool { return p != PermSubmit && p != PermView }) {
			return fmt.Errorf("%w: an external_ref ([A-Za-z0-9._:-]{1,128}), a trust domain, a policy, and the permissions submit or view", ErrInvalid)
		}
		if _, err := authz.CompilePattern(m.Pattern); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		return store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
			if _, err := loadPolicy(ctx, tx, m.Policy, 0); errors.Is(err, ErrNotFound) {
				return fmt.Errorf("%w: no policy %q", ErrInvalid, m.Policy)
			} else if err != nil {
				return err
			}
			var (
				id    uuid.UUID
				ent   uuid.UUID
				found = true
			)
			var was ManagedAccess
			err := tx.QueryRow(ctx, `select m.id, e.id, m.trust_domain, m.pattern, m.policy, m.permissions from veho.managed_access m
				join veho.entitlements e on e.managed_access_id = m.id where m.owner = $1 and m.external_ref = $2 for update of m`, owner, m.ExternalRef).
				Scan(&id, &ent, &was.TrustDomain, &was.Pattern, &was.Policy, &was.Permissions)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				found = false
			case err != nil:
				return err
			}
			if found && was.TrustDomain == m.TrustDomain && was.Pattern == m.Pattern && was.Policy == m.Policy && slices.Equal(was.Permissions, perms) {
				return nil
			}
			changed = true
			if !found {
				if err := tx.QueryRow(ctx, `insert into veho.managed_access (tenant_id, owner, external_ref, trust_domain, pattern, policy, permissions)
					values (veho.current_tenant(), $1, $2, $3, $4, $5, $6) returning id`, owner, m.ExternalRef, m.TrustDomain, m.Pattern, m.Policy, perms).Scan(&id); err != nil {
					return err
				}
				if err := tx.QueryRow(ctx, `insert into veho.entitlements (tenant_id, kind, issuer, subject_pattern, roles, managed_access_id)
					values (veho.current_tenant(), 'spiffe', $1, $2, $3, $4) returning id`, m.TrustDomain, m.Pattern, []string{authz.Submitter}, id).Scan(&ent); err != nil {
					return err
				}
			} else {
				if _, err := tx.Exec(ctx, `update veho.managed_access set trust_domain = $2, pattern = $3, policy = $4, permissions = $5, updated_at = now()
					where id = $1`, id, m.TrustDomain, m.Pattern, m.Policy, perms); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, "update veho.entitlements set issuer = $2, subject_pattern = $3 where id = $1", ent, m.TrustDomain, m.Pattern); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, "delete from veho.policy_grants where entitlement_id = $1", ent); err != nil {
					return err
				}
			}
			for _, p := range perms {
				if _, err := tx.Exec(ctx, `insert into veho.policy_grants (tenant_id, policy, grantee, permission, entitlement_id)
					values (veho.current_tenant(), $1, $2, $3, $4)`, m.Policy, "entitlement:"+ent.String(), p, ent); err != nil {
					return err
				}
			}
			return nil
		})
	}()
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.Code == "VHP01" {
		err = fmt.Errorf("%w: a tenant has at most 1000 patterns", ErrQuota)
	}
	if changed || err != nil {
		e.emitAdmin(ctx, "MANAGED_ACCESS_PUT", &tenant, "managed_access", m.ExternalRef, err, map[string]any{"owner": owner,
			"trust_domain": m.TrustDomain, "pattern": m.Pattern, "policy": m.Policy, "permissions": perms})
	}
	if err != nil {
		return ManagedAccess{}, false, fmt.Errorf("engine: put managed access: %w", err)
	}
	out, err = e.GetManagedAccess(ctx, tenant, owner, m.ExternalRef)
	return out, changed, err
}

// GetManagedAccess returns owner's access ref.
func (e *Engine) GetManagedAccess(ctx context.Context, tenant uuid.UUID, owner, ref string) (ManagedAccess, error) {
	var out ManagedAccess
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		var err error
		out, err = scanManaged(tx.QueryRow(ctx, "select "+managedColumns+" from veho.managed_access m where m.owner = $1 and m.external_ref = $2", owner, ref))
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("managed access %q: %w", ref, ErrNotFound)
		}
		return err
	})
	if err != nil {
		return ManagedAccess{}, fmt.Errorf("engine: managed access: %w", err)
	}
	return out, nil
}

// ListManagedAccess returns owner's accesses, or all the tenant's for nil.
func (e *Engine) ListManagedAccess(ctx context.Context, tenant uuid.UUID, owner *string) ([]ManagedAccess, error) {
	var out []ManagedAccess
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "select "+managedColumns+" from veho.managed_access m where $1::text is null or m.owner = $1 order by m.owner, m.external_ref", owner)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			m, err := scanManaged(rows)
			if err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("engine: list managed access: %w", err)
	}
	return out, nil
}

// DeleteManagedAccess removes owner's access ref, with its entitlement and
// grants; a missing one is not an error.
func (e *Engine) DeleteManagedAccess(ctx context.Context, tenant uuid.UUID, owner, ref string) error {
	var n int64
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "delete from veho.managed_access where owner = $1 and external_ref = $2", owner, ref)
		n = tag.RowsAffected()
		return err
	})
	if n > 0 || err != nil {
		e.emitAdmin(ctx, "MANAGED_ACCESS_DELETE", &tenant, "managed_access", ref, err, map[string]string{"owner": owner})
	}
	if err != nil {
		return fmt.Errorf("engine: delete managed access: %w", err)
	}
	return nil
}

// SuspendManagedAccess suspends owner's access ref, or resumes it.
func (e *Engine) SuspendManagedAccess(ctx context.Context, tenant uuid.UUID, owner, ref string, suspend bool) (ManagedAccess, error) {
	err := store.InTenant(ctx, e.api, tenant, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update veho.managed_access set suspended_at = case when $3 then coalesce(suspended_at, now()) end
			where owner = $1 and external_ref = $2`, owner, ref, suspend)
		if err == nil && tag.RowsAffected() == 0 {
			return fmt.Errorf("managed access %q: %w", ref, ErrNotFound)
		}
		return err
	})
	action := "MANAGED_ACCESS_RESUME"
	if suspend {
		action = "MANAGED_ACCESS_SUSPEND"
	}
	e.emitAdmin(ctx, action, &tenant, "managed_access", ref, err, map[string]string{"owner": owner})
	if err != nil {
		return ManagedAccess{}, fmt.Errorf("engine: suspend managed access: %w", err)
	}
	return e.GetManagedAccess(ctx, tenant, owner, ref)
}
