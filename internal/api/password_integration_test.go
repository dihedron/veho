//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/internal/audit"
	"github.com/dihedron/veho/internal/authz"
	"github.com/dihedron/veho/internal/passauth"
	"github.com/dihedron/veho/internal/store"
	"github.com/dihedron/veho/internal/store/migrate"
	"github.com/dihedron/veho/migrations"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// setupDev is setup on the development database (VEHO_TEST_DEV_*), which it
// migrates and marks the first time (veho-deployment-modes.md §3).
func setupDev(t *testing.T, o Options) *fixture {
	t.Helper()
	for _, role := range []string{"", "DBOS_", "API_", "WORKER_"} {
		v := os.Getenv("VEHO_TEST_DEV_" + role + "DATABASE_URL")
		if v == "" {
			t.Skip("VEHO_TEST_DEV_DATABASE_URL is not set: run with test/lab/lab.sh test or test/ci/postgres.sh")
		}
		t.Setenv("VEHO_TEST_"+role+"DATABASE_URL", v)
	}
	ctx := context.Background()
	conn, err := store.Connect(ctx, os.Getenv("VEHO_TEST_DATABASE_URL"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	var schema bool
	if err := conn.QueryRow(ctx, "select exists (select 1 from pg_tables where schemaname = 'veho' and tablename = 'schema_migrations')").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	if _, err := migrate.Apply(ctx, conn, migrations.FS); err != nil {
		t.Fatal(err)
	}
	if !schema {
		if _, err := conn.Exec(ctx, "insert into veho.deployment (mode) values ('development')"); err != nil {
			t.Fatal(err)
		}
	}
	o.Mode = "development"
	return setup(t, o)
}

// conn is a gRPC connection to the fixture's server, which adds nothing.
func (f *fixture) conn(t *testing.T) *grpc.ClientConn {
	t.Helper()
	c, err := grpc.NewClient(f.addr, grpc.WithTransportCredentials(credentials.NewTLS(f.tlsConfig())))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// bearer is a context of token, in tenant (none for "").
func bearer(token, tenant string) context.Context {
	ctx := metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+token)
	if tenant != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "x-veho-tenant", tenant)
	}
	return ctx
}

func code(err error) codes.Code { return status.Code(err) }

// DM-T2: outside development, nothing of local users works: the RPCs, the
// database's functions, a token of their form.
func TestPasswordOutsideDevelopment(t *testing.T) {
	f := setup(t, Options{Mode: "full"})
	c := f.conn(t)
	ctx := context.Background()
	auth, users := vehov1.NewAuthServiceClient(c), vehov1.NewLocalUserServiceClient(c)
	if _, err := auth.PasswordLogin(ctx, &vehov1.PasswordLoginRequest{Issuer: "local", Username: "alice", Password: "a password of 12"}); code(err) != codes.Unimplemented {
		t.Errorf("PasswordLogin: %v", err)
	}
	if _, err := users.ListLocalUsers(as(f.keys["platform"]), &vehov1.ListLocalUsersRequest{}); code(err) != codes.Unimplemented {
		t.Errorf("ListLocalUsers: %v", err)
	}
	if _, err := f.api.Exec(ctx, "select veho.local_user_create('alice', '$argon2id$x', true)"); err == nil || !strings.Contains(err.Error(), "development database only") {
		t.Errorf("local_user_create on a database not marked: %v", err)
	}
	token, _, _ := passauth.NewToken()
	if _, err := vehov1.NewIdentityServiceClient(c).WhoAmI(bearer(token, ""), &vehov1.WhoAmIRequest{}); code(err) != codes.Unauthenticated {
		t.Errorf("a token of the form: %v", err)
	}
	cfg, err := auth.GetConfig(ctx, &vehov1.GetConfigRequest{})
	if err != nil || cfg.GetMode() != "full" || len(cfg.GetPasswordIssuers()) != 0 {
		t.Errorf("GetConfig: %v %v", cfg, err)
	}
}

// DM-T3 to DM-T6: the life of a local user, through the API.
func TestLocalUsers(t *testing.T) {
	var logs bytes.Buffer
	defer slog.SetDefault(slog.Default())
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	rec := &audit.Recorder{}
	gate := passauth.NewGate(4)
	gate.Address = passauth.Rate{PerSecond: 100, Burst: 100}
	f := setupDev(t, Options{Audit: rec, PasswordGate: gate})
	c := f.conn(t)
	ctx := context.Background()
	auth, users, who := vehov1.NewAuthServiceClient(c), vehov1.NewLocalUserServiceClient(c), vehov1.NewIdentityServiceClient(c)
	jobs := vehov1.NewJobServiceClient(c)
	var tenant string
	if err := f.migrator.QueryRow(ctx, "select name from veho.tenants where id = $1", f.a).Scan(&tenant); err != nil {
		t.Fatal(err)
	}

	cfg, err := auth.GetConfig(ctx, &vehov1.GetConfigRequest{})
	if err != nil || cfg.GetMode() != "development" || len(cfg.GetPasswordIssuers()) != 1 || cfg.GetPasswordIssuers()[0] != "local" {
		t.Errorf("GetConfig: %v %v", cfg, err)
	}
	user := "u" + uuid.New().String()[:8]
	canary := "canary-" + uuid.New().String()
	login := func(pw string) (*vehov1.PasswordLoginResponse, error) {
		return auth.PasswordLogin(ctx, &vehov1.PasswordLoginRequest{Issuer: "local", Username: user, Password: pw})
	}

	// DM-T3: a platform administrator creates; a tenant admin may not
	if _, err := users.CreateLocalUser(as(f.keys["a-admin"]), &vehov1.CreateLocalUserRequest{Username: user, Password: canary}); code(err) != codes.PermissionDenied {
		t.Errorf("a tenant admin creates: %v", err)
	}
	if _, err := users.CreateLocalUser(as(f.keys["platform"]), &vehov1.CreateLocalUserRequest{Username: user, Password: "short"}); code(err) != codes.InvalidArgument {
		t.Errorf("a short password: %v", err)
	}
	u, err := users.CreateLocalUser(as(f.keys["platform"]), &vehov1.CreateLocalUserRequest{Username: user, Password: canary})
	if err != nil || !u.GetMustChange() || u.GetDisabled() {
		t.Fatalf("create: %v %v", u, err)
	}
	if _, err := users.CreateLocalUser(as(f.keys["platform"]), &vehov1.CreateLocalUserRequest{Username: user, Password: canary}); code(err) != codes.AlreadyExists {
		t.Errorf("twice: %v", err)
	}
	if _, err := f.migrator.Exec(ctx, `insert into veho.entitlements (tenant_id, kind, issuer, subject, roles) values ($1, 'local', 'local', $2, $3)`,
		f.a, user, []string{authz.Reader}); err != nil {
		t.Fatal(err)
	}

	// DM-T5: the same answer for a wrong password and an unknown user, in
	// a comparable time
	// the median of three, after a first unknown user, which also makes the
	// lazy dummy hash once per process
	_, _ = auth.PasswordLogin(ctx, &vehov1.PasswordLoginRequest{Issuer: "local", Username: "warm-" + user, Password: "not the password at all"})
	timed := func(name, pw string) (time.Duration, error) {
		var (
			ds  []time.Duration
			err error
		)
		for range 3 {
			start := time.Now()
			_, err = auth.PasswordLogin(ctx, &vehov1.PasswordLoginRequest{Issuer: "local", Username: name, Password: pw})
			ds = append(ds, time.Since(start))
		}
		slices.Sort(ds)
		return ds[1], err
	}
	known, errKnown := timed(user, "not the password at all")
	unknown, errUnknown := timed("nobody-"+user, "not the password at all")
	if code(errKnown) != codes.Unauthenticated || errKnown.Error() != errUnknown.Error() {
		t.Errorf("wrong password %v, unknown user %v", errKnown, errUnknown)
	}
	if unknown < known/3 || known < unknown/3 {
		t.Errorf("times: known %v, unknown %v", known, unknown)
	}

	// the first sign-in: the password must change first
	first, err := login(canary)
	if err != nil || !first.GetMustChange() || !strings.HasPrefix(first.GetAccessToken(), passauth.TokenPrefix) {
		t.Fatalf("first sign-in: %v %v", first, err)
	}
	token := first.GetAccessToken()
	if _, err := jobs.ListJobs(bearer(token, tenant), &vehov1.ListJobsRequest{}); reason(err) != "password_change_required" {
		t.Errorf("before the change: %v", err)
	}
	if _, err := auth.ChangePassword(bearer(token, ""), &vehov1.ChangePasswordRequest{CurrentPassword: "wrong current pw", NewPassword: "a new password 1"}); code(err) != codes.PermissionDenied {
		t.Errorf("a wrong current password: %v", err)
	}
	if _, err := auth.ChangePassword(bearer(token, ""), &vehov1.ChangePasswordRequest{CurrentPassword: canary, NewPassword: "a new password 1"}); err != nil {
		t.Fatalf("change: %v", err)
	}
	// DM-T4: as any identity, in the tenant of its entitlement
	if _, err := jobs.ListJobs(bearer(token, tenant), &vehov1.ListJobsRequest{}); err != nil {
		t.Errorf("after the change, the same token: %v", err)
	}
	me, err := who.WhoAmI(bearer(token, ""), &vehov1.WhoAmIRequest{})
	if err != nil || me.GetName() != "local:"+user || len(me.GetTenants()) != 1 {
		t.Errorf("WhoAmI: %v %v", me, err)
	}
	if _, err := login(canary); code(err) != codes.Unauthenticated {
		t.Errorf("the old password: %v", err)
	}
	second, err := login("a new password 1")
	if err != nil || second.GetMustChange() {
		t.Fatalf("the new password: %v %v", second, err)
	}

	// a reset ends the tokens and asks for a change
	if _, err := users.SetLocalUserPassword(as(f.keys["platform"]), &vehov1.SetLocalUserPasswordRequest{Username: user, Password: "reset password 2"}); err != nil {
		t.Fatal(err)
	}
	for _, tk := range []string{token, second.GetAccessToken()} {
		if _, err := who.WhoAmI(bearer(tk, ""), &vehov1.WhoAmIRequest{}); code(err) != codes.Unauthenticated {
			t.Errorf("a token after the reset: %v", err)
		}
	}
	third, err := login("reset password 2")
	if err != nil || !third.GetMustChange() {
		t.Fatalf("after the reset: %v %v", third, err)
	}

	// disable, enable, delete
	if _, err := users.DisableLocalUser(as(f.keys["platform"]), &vehov1.LocalUserRequest{Username: user}); err != nil {
		t.Fatal(err)
	}
	if _, err := who.WhoAmI(bearer(third.GetAccessToken(), ""), &vehov1.WhoAmIRequest{}); code(err) != codes.Unauthenticated {
		t.Errorf("a disabled user's token: %v", err)
	}
	if _, err := login("reset password 2"); code(err) != codes.Unauthenticated {
		t.Errorf("a disabled user signs in: %v", err)
	}
	if _, err := users.EnableLocalUser(as(f.keys["platform"]), &vehov1.LocalUserRequest{Username: user}); err != nil {
		t.Fatal(err)
	}
	fourth, err := login("reset password 2")
	if err != nil {
		t.Fatalf("enabled: %v", err)
	}
	if _, err := auth.Logout(bearer(fourth.GetAccessToken(), ""), &vehov1.LogoutRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := who.WhoAmI(bearer(fourth.GetAccessToken(), ""), &vehov1.WhoAmIRequest{}); code(err) != codes.Unauthenticated {
		t.Errorf("after the logout: %v", err)
	}
	list, err := users.ListLocalUsers(as(f.keys["platform"]), &vehov1.ListLocalUsersRequest{})
	if err != nil || len(list.GetUsers()) == 0 {
		t.Errorf("list: %v %v", list, err)
	}
	if _, err := users.DeleteLocalUser(as(f.keys["platform"]), &vehov1.LocalUserRequest{Username: user}); err != nil {
		t.Fatal(err)
	}
	if _, err := login("reset password 2"); code(err) != codes.Unauthenticated {
		t.Errorf("a deleted user signs in: %v", err)
	}

	// DM-T6: the canary password and the tokens nowhere
	events, _ := json.Marshal(rec.Events())
	var dump string
	if err := f.migrator.QueryRow(ctx, `select coalesce(string_agg(t::text, ' '), '') from veho.password_tokens t`).Scan(&dump); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{canary, "a new password 1", "reset password 2", token[len(passauth.TokenPrefix):], second.GetAccessToken()[len(passauth.TokenPrefix):]} {
		for where, text := range map[string]string{"the log": logs.String(), "the audit": string(events), "the tokens' table": dump} {
			if strings.Contains(text, secret) {
				t.Errorf("%q in %s", secret, where)
			}
		}
	}
	if !strings.Contains(string(events), "LOCAL_LOGIN") || !strings.Contains(string(events), "LOCAL_USER_DELETE") {
		t.Errorf("the audit: %s", events)
	}
}

// DM-T5: an address over its limit is refused, and the right password still
// works from another address.
func TestPasswordLimits(t *testing.T) {
	gate := passauth.NewGate(4)
	gate.Address = passauth.Rate{PerSecond: 0.001, Burst: 3}
	gate.Slow = 10 * time.Millisecond
	f := setupDev(t, Options{PasswordGate: gate})
	ctx := context.Background()
	user := "u" + uuid.New().String()[:8]
	if _, err := vehov1.NewLocalUserServiceClient(f.conn(t)).CreateLocalUser(as(f.keys["platform"]),
		&vehov1.CreateLocalUserRequest{Username: user, Password: "the right password"}); err != nil {
		t.Fatal(err)
	}
	auth := vehov1.NewAuthServiceClient(f.conn(t))
	attempt := func(ctx context.Context, pw string) error {
		_, err := auth.PasswordLogin(ctx, &vehov1.PasswordLoginRequest{Issuer: "local", Username: user, Password: pw})
		return err
	}
	for i := range 3 {
		if err := attempt(ctx, fmt.Sprintf("wrong password %d", i)); code(err) != codes.Unauthenticated {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if err := attempt(ctx, "the right password"); reason(err) != "rate_limited" {
		t.Errorf("over the address's limit: %v", err)
	}
	// the right password from another address: every client here is
	// 127.0.0.1, so the address's limit is lifted to stand for another one;
	// the username, slowed by the failures, is not locked
	gate.Address = passauth.Rate{PerSecond: 100, Burst: 100}
	time.Sleep(50 * time.Millisecond) // the bucket refills at the new rate
	if err := attempt(ctx, "the right password"); err != nil {
		t.Errorf("the right password, the username slowed: %v", err)
	}
}

// The refusals of the password sign-in and of LocalUserService: outside
// development every call, and in development each malformed request.
func TestPasswordRefusals(t *testing.T) {
	full := setup(t, Options{Mode: "full"})
	users := vehov1.NewLocalUserServiceClient(full.conn(t))
	auth := vehov1.NewAuthServiceClient(full.conn(t))
	pa := as(full.keys["platform"])
	for name, call := range map[string]func() error{
		"create": func() error {
			_, err := users.CreateLocalUser(pa, &vehov1.CreateLocalUserRequest{Username: "x"})
			return err
		},
		"reset": func() error {
			_, err := users.SetLocalUserPassword(pa, &vehov1.SetLocalUserPasswordRequest{Username: "x"})
			return err
		},
		"disable": func() error {
			_, err := users.DisableLocalUser(pa, &vehov1.LocalUserRequest{Username: "x"})
			return err
		},
		"enable": func() error { _, err := users.EnableLocalUser(pa, &vehov1.LocalUserRequest{Username: "x"}); return err },
		"delete": func() error { _, err := users.DeleteLocalUser(pa, &vehov1.LocalUserRequest{Username: "x"}); return err },
		"change": func() error {
			_, err := auth.ChangePassword(as(full.keys["a-admin"]), &vehov1.ChangePasswordRequest{CurrentPassword: "a", NewPassword: "b"})
			return err
		},
	} {
		if err := call(); code(err) != codes.Unimplemented {
			t.Errorf("%s outside development: %v", name, err)
		}
	}
	if _, err := auth.Logout(as(full.keys["a-admin"]), &vehov1.LogoutRequest{}); code(err) != codes.InvalidArgument {
		t.Errorf("the logout of an API key: %v", err)
	}

	f := setupDev(t, Options{})
	c := f.conn(t)
	users, auth = vehov1.NewLocalUserServiceClient(c), vehov1.NewAuthServiceClient(c)
	pa = as(f.keys["platform"])
	ctx := context.Background()
	for name, want := range map[string]struct {
		err  func() error
		code codes.Code
	}{
		"an empty username": {func() error {
			_, err := users.CreateLocalUser(pa, &vehov1.CreateLocalUserRequest{Password: "a long password"})
			return err
		}, codes.InvalidArgument},
		"a username out of form": {func() error {
			_, err := users.CreateLocalUser(pa, &vehov1.CreateLocalUserRequest{Username: "a*)(uid=*", Password: "a long password"})
			return err
		}, codes.InvalidArgument},
		"a short reset": {func() error {
			_, err := users.SetLocalUserPassword(pa, &vehov1.SetLocalUserPasswordRequest{Username: "nobody", Password: "short"})
			return err
		}, codes.InvalidArgument},
		"the reset of nobody": {func() error {
			_, err := users.SetLocalUserPassword(pa, &vehov1.SetLocalUserPasswordRequest{Username: "nobody-at-all", Password: "a long password"})
			return err
		}, codes.NotFound},
		"the disable of nobody": {func() error {
			_, err := users.DisableLocalUser(pa, &vehov1.LocalUserRequest{Username: "nobody-at-all"})
			return err
		}, codes.NotFound},
		"the delete of nobody": {func() error {
			_, err := users.DeleteLocalUser(pa, &vehov1.LocalUserRequest{Username: "nobody-at-all"})
			return err
		}, codes.NotFound},
		"another issuer": {func() error {
			_, err := auth.PasswordLogin(ctx, &vehov1.PasswordLoginRequest{Issuer: "corp", Username: "a", Password: "b"})
			return err
		}, codes.InvalidArgument},
		"a username out of form, signing in": {func() error {
			_, err := auth.PasswordLogin(ctx, &vehov1.PasswordLoginRequest{Username: "A*", Password: "a long password"})
			return err
		}, codes.Unauthenticated},
		"a token out of form": {func() error {
			_, err := vehov1.NewIdentityServiceClient(c).WhoAmI(bearer(passauth.TokenPrefix+"short", ""), &vehov1.WhoAmIRequest{})
			return err
		}, codes.Unauthenticated},
		"a change by an API key": {func() error {
			_, err := auth.ChangePassword(as(f.keys["a-admin"]), &vehov1.ChangePasswordRequest{CurrentPassword: "a", NewPassword: "b"})
			return err
		}, codes.Unimplemented},
	} {
		if err := want.err(); code(err) != want.code {
			t.Errorf("%s: %v, want %s", name, err, want.code)
		}
	}
	// a change to a short password, or to the same one
	user := "u" + uuid.New().String()[:8]
	if _, err := users.CreateLocalUser(pa, &vehov1.CreateLocalUserRequest{Username: user, Password: "the first password"}); err != nil {
		t.Fatal(err)
	}
	in, err := auth.PasswordLogin(ctx, &vehov1.PasswordLoginRequest{Username: user, Password: "the first password"})
	if err != nil {
		t.Fatal(err)
	}
	for _, next := range []string{"short", "the first password"} {
		if _, err := auth.ChangePassword(bearer(in.GetAccessToken(), ""), &vehov1.ChangePasswordRequest{CurrentPassword: "the first password", NewPassword: next}); code(err) != codes.InvalidArgument {
			t.Errorf("a change to %q: %v", next, err)
		}
	}
}
