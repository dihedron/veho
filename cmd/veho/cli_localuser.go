package main

import (
	"errors"
	"io"
	"os"
	"strings"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
)

// LocalUserCommand is "veho localuser": the local users of a development
// deployment (.specs/veho-deployment-modes.md §4), for a platform
// administrator.
type LocalUserCommand struct {
	Create      LocalUserCreateCommand      `command:"create" description:"Create a local user, who changes the password at the first sign-in"`
	List        LocalUserListCommand        `command:"list" description:"List the local users"`
	Disable     LocalUserDisableCommand     `command:"disable" description:"Disable a local user: its sessions end"`
	Enable      LocalUserEnableCommand      `command:"enable" description:"Enable a disabled local user"`
	Delete      LocalUserDeleteCommand      `command:"delete" description:"Delete a local user: its sessions end"`
	SetPassword LocalUserSetPasswordCommand `command:"set-password" description:"Reset a local user's password: it must change it, and its sessions end"`
}

// passwordInput reads a password from a file or standard input, never from
// an argument (DM-6); one trailing line break is dropped.
type passwordInput struct {
	PasswordFile string `long:"password-file" description:"The password's file"`
	Stdin        bool   `long:"stdin" description:"Read the password from standard input"`
}

func (p passwordInput) read() (string, error) {
	var (
		b   []byte
		err error
	)
	switch {
	case (p.PasswordFile == "") == !p.Stdin:
		return "", errors.New("give --password-file or --stdin")
	case p.Stdin:
		b, err = io.ReadAll(io.LimitReader(os.Stdin, 4096))
	default:
		b, err = os.ReadFile(p.PasswordFile)
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"), nil
}

// LocalUserCreateCommand is "veho localuser create".
type LocalUserCreateCommand struct {
	apiOptions
	nameArg
	passwordInput
}

// Execute creates the user.
func (cmd *LocalUserCreateCommand) Execute([]string) error {
	pw, err := cmd.read()
	if err != nil {
		return err
	}
	return cmd.show("veho.v1.LocalUserService.CreateLocalUser", &vehov1.CreateLocalUserRequest{Username: cmd.Args.Name, Password: pw}, &vehov1.LocalUser{})
}

// LocalUserListCommand is "veho localuser list".
type LocalUserListCommand struct{ apiOptions }

// Execute prints the users.
func (cmd *LocalUserListCommand) Execute([]string) error {
	return cmd.show("veho.v1.LocalUserService.ListLocalUsers", &vehov1.ListLocalUsersRequest{}, &vehov1.ListLocalUsersResponse{},
		"username", "must_change", "disabled", "changed_at")
}

// LocalUserDisableCommand is "veho localuser disable".
type LocalUserDisableCommand struct {
	apiOptions
	nameArg
}

// Execute disables the user.
func (cmd *LocalUserDisableCommand) Execute([]string) error {
	return cmd.show("veho.v1.LocalUserService.DisableLocalUser", &vehov1.LocalUserRequest{Username: cmd.Args.Name}, &vehov1.LocalUser{})
}

// LocalUserEnableCommand is "veho localuser enable".
type LocalUserEnableCommand struct {
	apiOptions
	nameArg
}

// Execute enables the user.
func (cmd *LocalUserEnableCommand) Execute([]string) error {
	return cmd.show("veho.v1.LocalUserService.EnableLocalUser", &vehov1.LocalUserRequest{Username: cmd.Args.Name}, &vehov1.LocalUser{})
}

// LocalUserDeleteCommand is "veho localuser delete".
type LocalUserDeleteCommand struct {
	apiOptions
	nameArg
}

// Execute deletes the user.
func (cmd *LocalUserDeleteCommand) Execute([]string) error {
	return cmd.show("veho.v1.LocalUserService.DeleteLocalUser", &vehov1.LocalUserRequest{Username: cmd.Args.Name}, &vehov1.DeleteLocalUserResponse{})
}

// LocalUserSetPasswordCommand is "veho localuser set-password".
type LocalUserSetPasswordCommand struct {
	apiOptions
	nameArg
	passwordInput
}

// Execute resets the password.
func (cmd *LocalUserSetPasswordCommand) Execute([]string) error {
	pw, err := cmd.read()
	if err != nil {
		return err
	}
	return cmd.show("veho.v1.LocalUserService.SetLocalUserPassword", &vehov1.SetLocalUserPasswordRequest{Username: cmd.Args.Name, Password: pw}, &vehov1.LocalUser{})
}
