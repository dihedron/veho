package ui

import (
	"context"
	"net/http"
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

// matrixCell is one action of an entity: a choice of scope.
type matrixCell struct {
	Action, Field, Selected string
	Scopes                  []string
	// Locked: the person's role lacks the action, so it cannot change it.
	Locked bool
}

// matrixRow is an entity's actions.
type matrixRow struct {
	Entity string
	Cells  []matrixCell
}

type roleForm struct {
	Name     string
	New      bool
	Builtin  bool
	Editable bool
	Rows     []matrixRow
}

// matrix lays the catalogue out by entity, with role's scopes selected;
// the scopes past the tenant are left out, and the actions that author does
// not hold are locked.
func matrix(role, author authz.Role) []matrixRow {
	var rows []matrixRow
	for _, e := range authz.Catalogue() {
		var scopes []string
		for _, sc := range e.Scopes {
			if sc <= authz.Tenant {
				scopes = append(scopes, sc.String())
			}
		}
		if len(scopes) == 0 {
			continue
		}
		perm := e.Entity + "." + e.Action
		if len(rows) == 0 || rows[len(rows)-1].Entity != e.Entity {
			rows = append(rows, matrixRow{Entity: e.Entity})
		}
		c := matrixCell{Action: e.Action, Field: "p:" + perm, Selected: role.Scope(perm).String(), Scopes: scopes, Locked: author.Scope(perm) == authz.None}
		rows[len(rows)-1].Cells = append(rows[len(rows)-1].Cells, c)
	}
	return rows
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
	rp.Rows = matrix(cur, author)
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
