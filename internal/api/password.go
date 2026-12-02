package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/internal/audit"
	"github.com/dihedron/veho/internal/passauth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Sign-in by password (.specs/veho-deployment-modes.md §4, §5): local users
// in a development deployment.

// localIssuer is the issuer of the local users' identities.
const localIssuer = "local"

// tokenTTL is how long an access token of a password sign-in lasts.
const tokenTTL = 8 * time.Hour

func (s *Server) development() bool { return s.mode == "development" }

var errNoPasswords = fail(pUnimplemented, "this deployment has no password sign-in")

// passwordPrincipal is the principal of an access token of a password
// sign-in (the API's bearer credential, §5).
func (s *Server) passwordPrincipal(ctx context.Context, token, tenant, role string) (Principal, error) {
	sum, ok := passauth.ParseToken(token)
	if !ok {
		return Principal{}, errBadKey
	}
	var (
		id         identity
		username   string
		checked    time.Time
		mustChange bool
	)
	err := s.api.QueryRow(ctx, "select kind, issuer, subject, username, groups, checked_at, must_change from veho.password_token_use($1)", sum).
		Scan(&id.kind, &id.issuer, &id.subject, &username, &id.groups, &checked, &mustChange)
	if errors.Is(err, pgx.ErrNoRows) {
		return Principal{}, errBadKey
	}
	if err != nil {
		return Principal{}, fmt.Errorf("api: a password token: %w", err)
	}
	if id.kind == "local" && !s.development() { // the database refuses too (DM-7)
		return Principal{}, errBadKey
	}
	if mustChange || (tenant == "" && ctx.Value(noTenantKey{}) != nil) {
		// a reset password, or a call of no tenant: who it is
		ctx = context.WithValue(ctx, noTenantKey{}, true)
		tenant = ""
	}
	p, err := entitle(ctx, s.api, id, tenant, role)
	p.mustChange, p.token = mustChange, sum
	return p, err
}

// passwordLogin checks a local user's password within the gate; ok is false
// for a wrong password, an unknown or a disabled user alike (DM-4).
func (s *Server) checkLocal(ctx context.Context, addr, username, password string) (ok, mustChange bool, err error) {
	ok, err = s.gate.Check(ctx, addr, username, func() bool {
		if passauth.CheckUsername(username) != nil {
			return passauth.VerifyUnknown(password)
		}
		var hash string
		var disabled bool
		qerr := s.api.QueryRow(ctx, "select password_hash, must_change, disabled from veho.local_user_login($1)", username).Scan(&hash, &mustChange, &disabled)
		if qerr != nil {
			if !errors.Is(qerr, pgx.ErrNoRows) {
				err = qerr
			}
			return passauth.VerifyUnknown(password)
		}
		return passauth.Verify(hash, password) && !disabled
	})
	return ok, mustChange, err
}

// PasswordLogin implements AuthService.
func (a authService) PasswordLogin(ctx context.Context, r *vehov1.PasswordLoginRequest) (*vehov1.PasswordLoginResponse, error) {
	s := a.s
	if !s.development() {
		return nil, errNoPasswords
	}
	if r.GetIssuer() != localIssuer && r.GetIssuer() != "" {
		return nil, fail(pInvalid, "no such password sign-in: "+r.GetIssuer())
	}
	addr, username := s.clientAddr(ctx), r.GetUsername()
	ok, mustChange, err := s.checkLocal(ctx, addr, username, r.GetPassword())
	switch {
	case errors.Is(err, passauth.ErrLimited):
		s.emitLogin(ctx, username, audit.Denied, "rate limited")
		return nil, fail(pRateLimited, err.Error())
	case err != nil:
		slog.ErrorContext(ctx, "api: password sign-in", "error", err)
		return nil, fail(pUnavailable, "the sign-in is unavailable")
	case !ok:
		s.emitLogin(ctx, username, audit.Denied, "wrong username or password")
		return nil, fail(pUnauthenticated, "wrong username or password")
	}
	token, sum, err := passauth.NewToken()
	if err != nil {
		return nil, fail(pInternal, "the sign-in failed")
	}
	if _, err := s.api.Exec(ctx, "select veho.password_token_create($1, 'local', $2, $3, $3, '{}', make_interval(secs => $4))",
		sum, localIssuer, username, tokenTTL.Seconds()); err != nil {
		slog.ErrorContext(ctx, "api: password sign-in: the token", "error", err)
		return nil, fail(pUnavailable, "the sign-in is unavailable")
	}
	s.emitLogin(ctx, username, audit.Success, "")
	return &vehov1.PasswordLoginResponse{AccessToken: token, ExpiresInSeconds: int64(tokenTTL.Seconds()), MustChange: mustChange}, nil
}

func (s *Server) emitLogin(ctx context.Context, username, outcome, reason string) {
	details := map[string]string{"issuer": localIssuer, "remote": s.clientAddr(ctx)}
	if reason != "" {
		details["reason"] = reason
	}
	name := "local:" + username
	if passauth.CheckUsername(username) != nil {
		name = "local:(invalid)" // never echo what may be a password typed in the wrong field
	}
	s.audit.Emit(ctx, audit.Event{Action: "LOCAL_LOGIN", Outcome: outcome, Principal: name, ResourceType: "session", Details: details})
}

// ChangePassword implements AuthService: a local user's own password, with
// the current one; the caller's other sessions end.
func (a authService) ChangePassword(ctx context.Context, r *vehov1.ChangePasswordRequest) (*vehov1.ChangePasswordResponse, error) {
	s := a.s
	p := principal(ctx)
	if !s.development() || p.id.kind != "local" {
		return nil, errNoPasswords
	}
	if err := passauth.CheckPassword(r.GetNewPassword()); err != nil {
		return nil, fail(pInvalid, err.Error())
	}
	if r.GetNewPassword() == r.GetCurrentPassword() {
		return nil, fail(pInvalid, "the new password is the current one")
	}
	ok, _, err := s.checkLocal(ctx, s.clientAddr(ctx), p.id.subject, r.GetCurrentPassword())
	switch {
	case errors.Is(err, passauth.ErrLimited):
		return nil, fail(pRateLimited, err.Error())
	case err != nil:
		return nil, fail(pUnavailable, "the change is unavailable")
	case !ok:
		return nil, fail(pPermission, "the current password is wrong")
	}
	hash, err := passauth.Hash(r.GetNewPassword())
	if err != nil {
		return nil, fail(pInternal, "the change failed")
	}
	// the caller's own token is kept, its UI session too (keep_session)
	var done bool
	if err := s.api.QueryRow(ctx, "select veho.local_user_set_password($1, $2, false, $3, $4)", p.id.subject, hash, p.token, keepSession(ctx)).Scan(&done); err != nil || !done {
		return nil, fail(pUnavailable, "the change is unavailable")
	}
	s.audit.Emit(ctx, audit.Event{Action: "LOCAL_USER_PASSWORD_CHANGE", Outcome: audit.Success, ResourceType: "localuser", ResourceName: p.id.subject})
	return &vehov1.ChangePasswordResponse{}, nil
}

// keepSessionMD carries the hash of the Web UI's session a change of
// password is made from, so that it survives; only the UI's own channel
// sets it.
const keepSessionMD = "x-veho-ui-session"

func keepSession(ctx context.Context) []byte {
	if v := first(ctx, keepSessionMD); len(v) == 64 {
		b := make([]byte, 32)
		if _, err := fmt.Sscanf(v, "%x", &b); err == nil {
			return b
		}
	}
	return nil
}

// Logout implements AuthService: the caller's access token is revoked.
func (a authService) Logout(ctx context.Context, _ *vehov1.LogoutRequest) (*vehov1.LogoutResponse, error) {
	p := principal(ctx)
	if p.token == nil {
		return nil, fail(pInvalid, "only the token of a password sign-in is revoked here")
	}
	if _, err := a.s.api.Exec(ctx, "select veho.password_token_revoke($1)", p.token); err != nil {
		return nil, fail(pUnavailable, "the logout is unavailable")
	}
	return &vehov1.LogoutResponse{}, nil
}

// localUsers is LocalUserService.
type localUsers struct {
	vehov1.UnimplementedLocalUserServiceServer
	s *Server
}

func (l localUsers) emit(ctx context.Context, action, username string, err error) {
	outcome := audit.Success
	if err != nil {
		outcome = audit.Failed
	}
	l.s.audit.Emit(ctx, audit.Event{Action: action, Outcome: outcome, ResourceType: "localuser", ResourceName: username})
}

// notSelf refuses that the caller disables or deletes itself, which would
// lock the last administrator out.
func notSelf(ctx context.Context, username string) error {
	if principal(ctx).Name == "local:"+username {
		return fail(pInvalid, "you cannot disable or delete yourself")
	}
	return nil
}

// usable refuses a call outside development, and a username out of form.
func (l localUsers) usable(username string) error {
	if !l.s.development() {
		return errNoPasswords
	}
	if username != "" {
		if err := passauth.CheckUsername(username); err != nil {
			return fail(pInvalid, err.Error())
		}
	}
	return nil
}

func (l localUsers) get(ctx context.Context, username string) (*vehov1.LocalUser, error) {
	users, err := l.list(ctx)
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		if u.GetUsername() == username {
			return u, nil
		}
	}
	return nil, fail(pNotFound, "no such local user")
}

func (l localUsers) list(ctx context.Context) ([]*vehov1.LocalUser, error) {
	rows, err := l.s.api.Query(ctx, "select username, must_change, disabled_at, created_at, changed_at from veho.local_user_list()")
	if err != nil {
		return nil, fmt.Errorf("api: local users: %w", err)
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*vehov1.LocalUser, error) {
		var (
			u                vehov1.LocalUser
			disabled         *time.Time
			created, changed time.Time
		)
		if err := r.Scan(&u.Username, &u.MustChange, &disabled, &created, &changed); err != nil {
			return nil, err
		}
		u.Disabled, u.CreatedAt, u.ChangedAt = disabled != nil, timestamppb.New(created), timestamppb.New(changed)
		return &u, nil
	})
}

// CreateLocalUser implements LocalUserService: the user changes the
// password at the first sign-in.
func (l localUsers) CreateLocalUser(ctx context.Context, r *vehov1.CreateLocalUserRequest) (*vehov1.LocalUser, error) {
	if err := l.usable(r.GetUsername()); err != nil {
		return nil, err
	}
	if r.GetUsername() == "" {
		return nil, fail(pInvalid, "a username is required")
	}
	if err := passauth.CheckPassword(r.GetPassword()); err != nil {
		return nil, fail(pInvalid, err.Error())
	}
	hash, err := passauth.Hash(r.GetPassword())
	if err != nil {
		return nil, err
	}
	_, err = l.s.api.Exec(ctx, "select veho.local_user_create($1, $2, true)", r.GetUsername(), hash)
	l.emit(ctx, "LOCAL_USER_CREATE", r.GetUsername(), err)
	if pgErr := (*pgconn.PgError)(nil); errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return nil, fail(pConflict, "the local user exists")
	}
	if err != nil {
		return nil, fmt.Errorf("api: create a local user: %w", err)
	}
	return l.get(ctx, r.GetUsername())
}

// ListLocalUsers implements LocalUserService.
func (l localUsers) ListLocalUsers(ctx context.Context, _ *vehov1.ListLocalUsersRequest) (*vehov1.ListLocalUsersResponse, error) {
	if err := l.usable(""); err != nil {
		return nil, err
	}
	users, err := l.list(ctx)
	if err != nil {
		return nil, err
	}
	return &vehov1.ListLocalUsersResponse{Users: users}, nil
}

// SetLocalUserPassword implements LocalUserService: a reset, which the user
// must change, and which ends its sessions.
func (l localUsers) SetLocalUserPassword(ctx context.Context, r *vehov1.SetLocalUserPasswordRequest) (*vehov1.LocalUser, error) {
	if err := l.usable(r.GetUsername()); err != nil {
		return nil, err
	}
	if err := passauth.CheckPassword(r.GetPassword()); err != nil {
		return nil, fail(pInvalid, err.Error())
	}
	hash, err := passauth.Hash(r.GetPassword())
	if err != nil {
		return nil, err
	}
	var found bool
	err = l.s.api.QueryRow(ctx, "select veho.local_user_set_password($1, $2, true, null, null)", r.GetUsername(), hash).Scan(&found)
	l.emit(ctx, "LOCAL_USER_PASSWORD_RESET", r.GetUsername(), err)
	if err != nil {
		return nil, fmt.Errorf("api: reset a password: %w", err)
	}
	if !found {
		return nil, fail(pNotFound, "no such local user")
	}
	return l.get(ctx, r.GetUsername())
}

func (l localUsers) disable(ctx context.Context, username string, disabled bool) (*vehov1.LocalUser, error) {
	if err := l.usable(username); err != nil {
		return nil, err
	}
	if disabled {
		if err := notSelf(ctx, username); err != nil {
			return nil, err
		}
	}
	var found bool
	err := l.s.api.QueryRow(ctx, "select veho.local_user_disable($1, $2)", username, disabled).Scan(&found)
	action := "LOCAL_USER_ENABLE"
	if disabled {
		action = "LOCAL_USER_DISABLE"
	}
	l.emit(ctx, action, username, err)
	if err != nil {
		return nil, fmt.Errorf("api: a local user: %w", err)
	}
	if !found {
		return nil, fail(pNotFound, "no such local user")
	}
	return l.get(ctx, username)
}

// DisableLocalUser implements LocalUserService: its sessions end.
func (l localUsers) DisableLocalUser(ctx context.Context, r *vehov1.LocalUserRequest) (*vehov1.LocalUser, error) {
	return l.disable(ctx, r.GetUsername(), true)
}

// EnableLocalUser implements LocalUserService.
func (l localUsers) EnableLocalUser(ctx context.Context, r *vehov1.LocalUserRequest) (*vehov1.LocalUser, error) {
	return l.disable(ctx, r.GetUsername(), false)
}

// DeleteLocalUser implements LocalUserService: its sessions end.
func (l localUsers) DeleteLocalUser(ctx context.Context, r *vehov1.LocalUserRequest) (*vehov1.DeleteLocalUserResponse, error) {
	if err := l.usable(r.GetUsername()); err != nil {
		return nil, err
	}
	if err := notSelf(ctx, r.GetUsername()); err != nil {
		return nil, err
	}
	var found bool
	err := l.s.api.QueryRow(ctx, "select veho.local_user_delete($1)", r.GetUsername()).Scan(&found)
	l.emit(ctx, "LOCAL_USER_DELETE", r.GetUsername(), err)
	if err != nil {
		return nil, fmt.Errorf("api: delete a local user: %w", err)
	}
	if !found {
		return nil, fail(pNotFound, "no such local user")
	}
	return &vehov1.DeleteLocalUserResponse{}, nil
}
