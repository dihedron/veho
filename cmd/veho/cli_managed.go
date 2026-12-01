package main

import (
	vehov1 "github.com/dihedron/veho/api/veho/v1"
)

// ManagedAccessCommand is "veho managedaccess" (veho-authentication.md §9):
// the accesses that an integrator (ligo's plugin) keeps; a tenant admin
// lists, suspends, resumes and deletes them.
type ManagedAccessCommand struct {
	List    ManagedAccessListCommand    `command:"list" description:"List the managed accesses: the caller's, or all of the tenant's for an admin"`
	Show    ManagedAccessShowCommand    `command:"show" description:"Show a managed access"`
	Put     ManagedAccessPutCommand     `command:"put" description:"Create or replace the caller's managed access"`
	Suspend ManagedAccessSuspendCommand `command:"suspend" description:"Make a managed access match nobody until it is resumed"`
	Resume  ManagedAccessResumeCommand  `command:"resume" description:"Resume a suspended managed access"`
	Delete  ManagedAccessDeleteCommand  `command:"delete" description:"Delete a managed access, with its entitlement and grants"`
}

// managedRef names a managed access: its external reference, and its owner
// when it is not the caller.
type managedRef struct {
	Owner string `long:"owner" description:"The owner's identity name, when not the caller (a tenant admin)"`
	Args  struct {
		Ref string `positional-arg-name:"external-ref" required:"true"`
	} `positional-args:"true"`
}

func (m managedRef) ref() *vehov1.ManagedAccessRef {
	return &vehov1.ManagedAccessRef{ExternalRef: m.Args.Ref, Owner: m.Owner}
}

// ManagedAccessListCommand is "veho managedaccess list".
type ManagedAccessListCommand struct{ apiOptions }

// Execute prints the accesses.
func (cmd *ManagedAccessListCommand) Execute([]string) error {
	return cmd.show("veho.v1.ManagedAccessService.ListManagedAccess", &vehov1.ListManagedAccessRequest{}, &vehov1.ListManagedAccessResponse{},
		"owner", "external_ref", "policy", "pattern", "suspended")
}

// ManagedAccessShowCommand is "veho managedaccess show".
type ManagedAccessShowCommand struct {
	apiOptions
	managedRef
}

// Execute prints the access.
func (cmd *ManagedAccessShowCommand) Execute([]string) error {
	return cmd.show("veho.v1.ManagedAccessService.GetManagedAccess", cmd.ref(), &vehov1.ManagedAccess{})
}

// ManagedAccessPutCommand is "veho managedaccess put".
type ManagedAccessPutCommand struct {
	apiOptions
	TrustDomain string   `long:"trust-domain" required:"true" description:"The workloads' SPIFFE trust domain"`
	Pattern     string   `long:"pattern" required:"true" description:"An RE2 pattern of their SPIFFE IDs, matched whole"`
	Policy      string   `long:"policy" required:"true" description:"The named policy they may use"`
	Permissions []string `long:"permission" required:"true" choice:"submit" choice:"view" description:"submit or view (repeat for both)"`
	Args        struct {
		Ref string `positional-arg-name:"external-ref" required:"true"`
	} `positional-args:"true"`
}

// Execute creates or replaces the access.
func (cmd *ManagedAccessPutCommand) Execute([]string) error {
	return cmd.show("veho.v1.ManagedAccessService.PutManagedAccess", &vehov1.PutManagedAccessRequest{ExternalRef: cmd.Args.Ref,
		TrustDomain: cmd.TrustDomain, Pattern: cmd.Pattern, Policy: cmd.Policy, Permissions: cmd.Permissions}, &vehov1.ManagedAccess{})
}

// ManagedAccessSuspendCommand is "veho managedaccess suspend".
type ManagedAccessSuspendCommand struct {
	apiOptions
	managedRef
}

// Execute suspends the access.
func (cmd *ManagedAccessSuspendCommand) Execute([]string) error {
	return cmd.show("veho.v1.ManagedAccessService.SuspendManagedAccess", cmd.ref(), &vehov1.ManagedAccess{})
}

// ManagedAccessResumeCommand is "veho managedaccess resume".
type ManagedAccessResumeCommand struct {
	apiOptions
	managedRef
}

// Execute resumes the access.
func (cmd *ManagedAccessResumeCommand) Execute([]string) error {
	return cmd.show("veho.v1.ManagedAccessService.ResumeManagedAccess", cmd.ref(), &vehov1.ManagedAccess{})
}

// ManagedAccessDeleteCommand is "veho managedaccess delete".
type ManagedAccessDeleteCommand struct {
	apiOptions
	managedRef
}

// Execute deletes the access.
func (cmd *ManagedAccessDeleteCommand) Execute([]string) error {
	return cmd.call("veho.v1.ManagedAccessService.DeleteManagedAccess", cmd.ref(), &vehov1.Empty{})
}
