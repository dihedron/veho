package main

import (
	vehov1 "github.com/dihedron/veho/api/veho/v1"
)

// RoleCommand is "veho role" (veho-authentication.md §3.4).
type RoleCommand struct {
	Permissions RolePermissionsCommand `command:"permissions" description:"List the permission catalogue: every entity and action, and their scopes"`
	List        RoleListCommand        `command:"list" description:"List the built-in roles and the tenant's own"`
	Show        RoleShowCommand        `command:"show" description:"Show a role and its permissions"`
	Create      RoleCreateCommand      `command:"create" description:"Define a role of the tenant"`
	Update      RoleUpdateCommand      `command:"update" description:"Replace the permissions of a role of the tenant"`
	Delete      RoleDeleteCommand      `command:"delete" description:"Delete a role that no entitlement or service account names"`
}

// RolePermissionsCommand is "veho role permissions".
type RolePermissionsCommand struct{ apiOptions }

// Execute prints the catalogue.
func (cmd *RolePermissionsCommand) Execute([]string) error {
	return cmd.show("veho.v1.RoleService.ListPermissions", &vehov1.ListPermissionsRequest{}, &vehov1.ListPermissionsResponse{},
		"entity", "action", "scopes")
}

// RoleListCommand is "veho role list".
type RoleListCommand struct{ apiOptions }

// Execute prints the roles.
func (cmd *RoleListCommand) Execute([]string) error {
	return cmd.show("veho.v1.RoleService.ListRoles", &vehov1.ListRolesRequest{}, &vehov1.ListRolesResponse{}, "name", "builtin", "permissions")
}

// RoleShowCommand is "veho role show".
type RoleShowCommand struct {
	apiOptions
	nameArg
}

// Execute prints the role.
func (cmd *RoleShowCommand) Execute([]string) error {
	return cmd.show("veho.v1.RoleService.GetRole", &vehov1.RoleName{Name: cmd.Args.Name}, &vehov1.Role{})
}

// RoleCreateCommand is "veho role create".
type RoleCreateCommand struct {
	apiOptions
	nameArg
	Permissions []string `long:"permission" short:"p" description:"A permission, entity.action:scope (repeat for more): see veho role permissions"`
}

// Execute creates the role.
func (cmd *RoleCreateCommand) Execute([]string) error {
	return cmd.show("veho.v1.RoleService.CreateRole", &vehov1.Role{Name: cmd.Args.Name, Permissions: cmd.Permissions}, &vehov1.Role{})
}

// RoleUpdateCommand is "veho role update": the permissions given replace
// the role's.
type RoleUpdateCommand struct {
	apiOptions
	nameArg
	Permissions []string `long:"permission" short:"p" description:"A permission, entity.action:scope (repeat for more); they replace the role's"`
}

// Execute replaces the role's permissions.
func (cmd *RoleUpdateCommand) Execute([]string) error {
	return cmd.show("veho.v1.RoleService.UpdateRole", &vehov1.Role{Name: cmd.Args.Name, Permissions: cmd.Permissions}, &vehov1.Role{})
}

// RoleDeleteCommand is "veho role delete".
type RoleDeleteCommand struct {
	apiOptions
	nameArg
}

// Execute deletes the role.
func (cmd *RoleDeleteCommand) Execute([]string) error {
	return cmd.call("veho.v1.RoleService.DeleteRole", &vehov1.RoleName{Name: cmd.Args.Name}, &vehov1.Empty{})
}
