package ui

import (
	"cmp"
	"context"
	"net/http"
	"slices"
	"strings"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/internal/authz"
)

// --- roles (veho-authentication.md §3.4, veho-webui.md §2)

// roleNames are the roles an entitlement or a service account of the
// session's tenant may name: the built-in ones, and the tenant's own when
// the person may list them.
func (s *Server) roleNames(r *http.Request) []string {
	list, err := vehov1.NewRoleServiceClient(s.conn).ListRoles(call(r, current(r)), &vehov1.ListRolesRequest{})
	if err != nil {
		return authz.TenantRoles()
	}
	var out []string
	for _, ro := range list.GetRoles() {
		out = append(out, ro.GetName())
	}
	return out
}

// roles is GET /ui/roles.
func (s *Server) roles(w http.ResponseWriter, r *http.Request) {
	list, err := vehov1.NewRoleServiceClient(s.conn).ListRoles(call(r, current(r)), &vehov1.ListRolesRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Roles", "/ui/roles")
	p.Content = list.GetRoles()
	s.page(w, r, http.StatusOK, "roles", p)
}

// rungs are the matrix's columns: no scope, then the ladder up to the
// tenant (veho-authentication.md §3.2).
var rungs = []authz.Scope{authz.None, authz.Own, authz.Granted, authz.Tenant}

// rung is one column of an action's row: a radio, or a greyed cell where
// the action has no such scope.
type rung struct {
	Value   string // "" for none
	Label   string
	OK      bool
	Checked bool
}

// permRow is one action of an entity: its rungs, one radio group.
type permRow struct {
	Action, Field, Selected string
	Rungs                   []rung
	// Locked: the person's role lacks the action, so it cannot change it.
	Locked bool
}

// permTable is an entity's table; Locked when every action is.
type permTable struct {
	Entity string
	Rows   []permRow
	Locked bool
}

type roleForm struct {
	Name     string
	New      bool
	Builtin  bool
	Editable bool
	Tables   []permTable
}

// matrix lays the catalogue out as one table per entity, with role's
// scopes selected and the actions author does not hold locked, ordered for
// three balanced columns (balance).
func matrix(role, author authz.Role) []permTable {
	var ts []permTable
	for _, e := range authz.Catalogue() {
		if e.Scopes[0] > authz.Tenant { // the platform's entities
			continue
		}
		perm := e.Entity + "." + e.Action
		if len(ts) == 0 || ts[len(ts)-1].Entity != e.Entity {
			ts = append(ts, permTable{Entity: e.Entity, Locked: true})
		}
		sel := role.Scope(perm)
		r := permRow{Action: e.Action, Field: "p:" + perm, Selected: sel.String(), Locked: author.Scope(perm) == authz.None}
		for _, sc := range rungs {
			r.Rungs = append(r.Rungs, rung{Value: sc.String(), Label: cmp.Or(sc.String(), "none"),
				OK: sc == authz.None || slices.Contains(e.Scopes, sc), Checked: sc == sel})
		}
		t := &ts[len(ts)-1]
		t.Rows = append(t.Rows, r)
		t.Locked = t.Locked && r.Locked
	}
	return balance(ts, 3)
}

// balance orders tables for n columns of near equal height (a table's
// rows and its head): the first stays first, the rest go, tallest first,
// to the shortest column; the columns follow one another.
func balance(ts []permTable, n int) []permTable {
	if len(ts) == 0 {
		return ts
	}
	cols, height := make([][]permTable, n), make([]int, n)
	cols[0], height[0] = []permTable{ts[0]}, len(ts[0].Rows)+1
	rest := slices.Clone(ts[1:])
	slices.SortStableFunc(rest, func(a, b permTable) int { return len(b.Rows) - len(a.Rows) })
	for _, t := range rest {
		c := slices.Index(height, slices.Min(height))
		cols[c], height[c] = append(cols[c], t), height[c]+len(t.Rows)+1
	}
	return slices.Concat(cols...)
}

// rolePerms reads the matrix of a submitted form.
func rolePerms(r *http.Request) []string {
	var out []string
	for _, e := range authz.Catalogue() {
		if v := r.PostFormValue("p:" + e.Entity + "." + e.Action); v != "" {
			out = append(out, e.Entity+"."+e.Action+":"+v)
		}
	}
	return out
}

// rolePage is GET /ui/roles/{name}, and /ui/roles/new.
func (s *Server) rolePage(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p := s.frame(r, "Role "+name, "/ui/roles")
	author := authz.Stored("", nil)
	for _, perm := range p.Perms {
		if n, sc, err := authz.Parse(perm); err == nil {
			author.Perms[n] = sc
		}
	}
	rp := roleForm{Name: name, New: name == "", Editable: p.Can("role.update")}
	cur := authz.Role{}
	if rp.New {
		p.Title, rp.Editable = "New role", p.Can("role.create")
	} else {
		ro, err := vehov1.NewRoleServiceClient(s.conn).GetRole(call(r, current(r)), &vehov1.RoleName{Name: name})
		if err != nil {
			s.apiError(w, r, err)
			return
		}
		cur, rp.Builtin = authz.Stored(name, ro.GetPermissions()), ro.GetBuiltin()
		if b, ok := authz.Builtin(name); ok {
			cur = b
		}
		rp.Editable = rp.Editable && !rp.Builtin
	}
	rp.Tables = matrix(cur, author)
	p.Content = rp
	s.page(w, r, http.StatusOK, "role", p)
}

// roleSave is POST /ui/roles (a new role) and /ui/roles/{name}.
func (s *Server) roleSave(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.act(w, r, "/ui/roles", func(ctx context.Context) error {
		c := vehov1.NewRoleServiceClient(s.conn)
		if name == "" {
			_, err := c.CreateRole(ctx, &vehov1.Role{Name: strings.TrimSpace(r.PostFormValue("name")), Permissions: rolePerms(r)})
			return err
		}
		_, err := c.UpdateRole(ctx, &vehov1.Role{Name: name, Permissions: rolePerms(r)})
		return err
	})
}

// roleDelete is POST /ui/roles/{name}/delete.
func (s *Server) roleDelete(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "/ui/roles", func(ctx context.Context) error {
		_, err := vehov1.NewRoleServiceClient(s.conn).DeleteRole(ctx, &vehov1.RoleName{Name: r.PathValue("name")})
		return err
	})
}
