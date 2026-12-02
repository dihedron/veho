package ui

import (
	"context"
	"encoding/hex"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/internal/audit"
	"google.golang.org/grpc/metadata"
)

// Sign-in by password in the Web UI (.specs/veho-deployment-modes.md §5):
// local users of a development deployment, people of an LDAP directory.

// localIssuer is the password sign-in of local users, as GetConfig names it.
const localIssuer = "local"

// preLoginCookie is the double-submit cookie of the password form (ligo
// §7.3): a random value, also in the form, that a cross-site post lacks.
const preLoginCookie = "__Host-veho_prelogin"

// password is whether issuer is a sign-in by password of this node.
func (s *Server) password(issuer string) bool {
	return (issuer == localIssuer && s.o.Development) || slices.Contains(s.o.Directories, issuer)
}

// localForm is GET /ui/login/{issuer} of a sign-in by password: the form,
// with a fresh pre-login value.
func (s *Server) localForm(w http.ResponseWriter, r *http.Request, issuer, failed string) {
	v := random()
	setCookie(w, preLoginCookie, v, int(loginTTL.Seconds()), http.SameSiteStrictMode)
	status := http.StatusOK
	if failed != "" {
		status = http.StatusUnauthorized
	}
	s.page(w, r, status, "login-local", Page{Title: "Sign in", Development: s.o.Development,
		Content: map[string]string{"Next": destination(r.URL.Query().Get("next")), "PreLogin": v, "Error": failed, "Issuer": issuer,
			"Local": map[bool]string{true: "yes"}[issuer == localIssuer]}})
}

// localLogin is POST /ui/login/{issuer}: the password checked by the API,
// then a session holding its token, as an OIDC login's would.
func (s *Server) localLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	issuer := r.PathValue("issuer")
	if !s.password(issuer) {
		s.message(w, r, http.StatusNotFound, "Sign in", "There is no such sign-in.")
		return
	}
	c, err := r.Cookie(preLoginCookie)
	if err != nil || !equal(c.Value, r.PostFormValue("prelogin")) {
		s.message(w, r, http.StatusBadRequest, "Sign in", "The sign-in has expired. Sign in again.")
		return
	}
	setCookie(w, preLoginCookie, "", -1, http.SameSiteStrictMode)
	username := strings.TrimSpace(r.PostFormValue("username"))
	md := metadata.Pairs("x-forwarded-for", clientIP(r), "x-request-id", requestID(ctx))
	resp, err := vehov1.NewAuthServiceClient(s.conn).PasswordLogin(metadata.NewOutgoingContext(ctx, md),
		&vehov1.PasswordLoginRequest{Issuer: issuer, Username: username, Password: r.PostFormValue("password")})
	if err != nil {
		s.localForm(w, r, issuer, "Wrong username or password, or too many attempts: try again.")
		return
	}
	t := tokens{Access: resp.GetAccessToken(), Expiry: time.Now().Add(time.Duration(resp.GetExpiresInSeconds()) * time.Second), User: username}
	who, err := vehov1.NewIdentityServiceClient(s.conn).WhoAmI(metadata.NewOutgoingContext(ctx, metadata.Pairs("authorization", "Bearer "+t.Access,
		"x-forwarded-for", clientIP(r))), &vehov1.WhoAmIRequest{})
	if err != nil {
		s.message(w, r, http.StatusServiceUnavailable, "Sign in", "The sign-in could not be completed. Try again.")
		return
	}
	if len(who.GetTenants()) == 0 && !resp.GetMustChange() {
		s.message(w, r, http.StatusForbidden, "Sign in", "You are signed in, but you may not use veho. Ask an administrator for access.")
		return
	}
	cookie := random()
	if err := s.createSession(ctx, cookie, issuer, who, "", t, r); err != nil {
		slog.ErrorContext(ctx, "ui: create a session", "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "Sign in", "The session cannot be created. Try again later.")
		return
	}
	s.o.Audit.Emit(ctx, audit.Event{Action: "UI_LOGIN", Outcome: audit.Success, Principal: who.GetName(), ResourceType: "session",
		Details: map[string]string{"issuer": issuer, "remote": clientIP(r)}})
	setCookie(w, sessionCookie, cookie, 0, http.SameSiteStrictMode)
	if cs := choices(who); len(cs) == 1 {
		if err := s.setTenant(ctx, hash(cookie), cs[0]); err != nil {
			slog.ErrorContext(ctx, "ui: set the tenant", "error", err)
		}
	}
	dest := destination(r.PostFormValue("next"))
	switch {
	case resp.GetMustChange():
		dest = "/ui/password"
	case len(choices(who)) > 1:
		dest = "/ui/tenant?next=" + dest
	}
	http.Redirect(w, r, dest, http.StatusSeeOther) //nolint:gosec // G710: destination() keeps a path under /ui/ (AU-4)
}

// passwordPage is GET /ui/password: a local user's change of password.
func (s *Server) passwordPage(w http.ResponseWriter, r *http.Request) {
	if current(r).issuer != localIssuer {
		s.message(w, r, http.StatusNotFound, "Password", "Your password is your identity provider's.")
		return
	}
	p := s.frame(r, "Change the password", "/ui/password")
	s.page(w, r, http.StatusOK, "password", p)
}

// passwordChange is POST /ui/password: this session survives, the others
// end.
func (s *Server) passwordChange(w http.ResponseWriter, r *http.Request) {
	sess := current(r)
	if sess.issuer != localIssuer {
		s.message(w, r, http.StatusNotFound, "Password", "Your password is your identity provider's.")
		return
	}
	next, again := r.PostFormValue("new"), r.PostFormValue("again")
	if next != again {
		s.message(w, r, http.StatusUnprocessableEntity, "Password", "The new passwords differ.")
		return
	}
	ctx := metadata.AppendToOutgoingContext(call(r, sess), "x-veho-ui-session", hex.EncodeToString(sess.hash))
	if _, err := vehov1.NewAuthServiceClient(s.conn).ChangePassword(ctx,
		&vehov1.ChangePasswordRequest{CurrentPassword: r.PostFormValue("current"), NewPassword: next}); err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, "/ui/")
}

// logoutLocal revokes a password session's token at the API.
func (s *Server) logoutLocal(r *http.Request, sess *session) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	md := metadata.Pairs("authorization", "Bearer "+sess.tokens.Access, "x-forwarded-for", clientIP(r))
	if _, err := vehov1.NewAuthServiceClient(s.conn).Logout(metadata.NewOutgoingContext(ctx, md), &vehov1.LogoutRequest{}); err != nil {
		slog.WarnContext(ctx, "ui: revoke a local token", "error", err)
	}
}

// localUsers is GET /ui/localusers: the platform administrator's.
func (s *Server) localUsers(w http.ResponseWriter, r *http.Request) {
	list, err := vehov1.NewLocalUserServiceClient(s.conn).ListLocalUsers(call(r, current(r)), &vehov1.ListLocalUsersRequest{})
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	p := s.frame(r, "Local users", "/ui/localusers")
	me, _ := strings.CutPrefix(current(r).identity, "local:")
	p.Content = localUsersPage{Users: list.GetUsers(), Me: me}
	s.page(w, r, http.StatusOK, "localusers", p)
}

// localUserCreate is POST /ui/localusers.
func (s *Server) localUserCreate(w http.ResponseWriter, r *http.Request) {
	if _, err := vehov1.NewLocalUserServiceClient(s.conn).CreateLocalUser(call(r, current(r)),
		&vehov1.CreateLocalUserRequest{Username: strings.TrimSpace(r.PostFormValue("username")), Password: r.PostFormValue("password")}); err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, "/ui/localusers")
}

// localUserAction is POST /ui/localusers/{name}/{action}: reset, disable,
// enable, delete.
func (s *Server) localUserAction(w http.ResponseWriter, r *http.Request) {
	c, name, action := vehov1.NewLocalUserServiceClient(s.conn), r.PathValue("name"), r.PathValue("action")
	if action == "" { // POST /ui/localusers/reset, the username in the form
		name, action = r.PostFormValue("username"), "reset"
	}
	ctx := call(r, current(r))
	var err error
	switch action {
	case "reset":
		_, err = c.SetLocalUserPassword(ctx, &vehov1.SetLocalUserPasswordRequest{Username: name, Password: r.PostFormValue("password")})
	case "disable":
		_, err = c.DisableLocalUser(ctx, &vehov1.LocalUserRequest{Username: name})
	case "enable":
		_, err = c.EnableLocalUser(ctx, &vehov1.LocalUserRequest{Username: name})
	case "delete":
		_, err = c.DeleteLocalUser(ctx, &vehov1.LocalUserRequest{Username: name})
	default:
		s.message(w, r, http.StatusNotFound, "Local users", "There is no such action.")
		return
	}
	if err != nil {
		s.apiError(w, r, err)
		return
	}
	go2(w, r, "/ui/localusers")
}

// localUsersPage is the local users, and the signed-in one's username, whose
// row offers no action: nobody disables or deletes themselves.
type localUsersPage struct {
	Users []*vehov1.LocalUser
	Me    string
}
