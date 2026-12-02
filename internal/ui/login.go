package ui

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"github.com/dihedron/veho/internal/audit"
	"github.com/dihedron/veho/internal/config"
	"github.com/dihedron/veho/internal/secrets"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/metadata"
)

const (
	loginCookie   = "__Host-veho_login"
	sessionCookie = "__Host-veho_session"
	loginTTL      = 10 * time.Minute
)

// issuer is the UI's confidential client at an api.oidc issuer.
type issuer struct {
	conf     config.UIIssuer
	url      string
	client   *http.Client
	secret   string
	redirect string
	base     context.Context // the provider's, for its keys: the server's lifetime

	mu       sync.Mutex
	provider *oidc.Provider
	ends     struct {
		EndSession string `json:"end_session_endpoint"`
		Revocation string `json:"revocation_endpoint"`
	}
}

func newIssuer(ctx context.Context, c config.UIIssuer, apis []config.OIDC, origin string) (*issuer, error) {
	var api *config.OIDC
	for i := range apis {
		if apis[i].Name == c.Name {
			api = &apis[i]
		}
	}
	if api == nil {
		return nil, fmt.Errorf("ui: issuer %s: not an api.oidc issuer", c.Name)
	}
	secret, err := readSecret(c.ClientSecretFile)
	if err != nil {
		return nil, fmt.Errorf("ui: issuer %s: %w", c.Name, err)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	if api.CAFile != "" {
		pem, err := os.ReadFile(api.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ui: issuer %s: %w", c.Name, err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ui: issuer %s: no certificate in %s", c.Name, api.CAFile)
		}
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	}
	i := &issuer{conf: c, url: api.Issuer, client: client, secret: secret, redirect: origin + "/ui/callback/" + c.Name}
	i.base = i.with(context.WithoutCancel(ctx))
	if _, err := i.discover(); err != nil {
		slog.WarnContext(ctx, "ui: OIDC issuer unreachable: discovered at its first login", "issuer", api.Issuer, "error", err)
	}
	return i, nil
}

// readSecret reads a client secret from a file only its owner can read.
func readSecret(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%s: mode %v: want 0600 or tighter", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path) //nolint:gosec // the operator's configuration
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return "", fmt.Errorf("%s: empty", path)
	}
	return s, nil
}

// with is ctx with the issuer's HTTP client, for go-oidc and oauth2.
func (i *issuer) with(ctx context.Context) context.Context {
	return context.WithValue(oidc.ClientContext(ctx, i.client), oauth2.HTTPClient, i.client)
}

// discover returns the provider, fetching its discovery document once.
func (i *issuer) discover() (*oidc.Provider, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.provider != nil {
		return i.provider, nil
	}
	// the provider keeps its context for the keys: the long-lived one; the
	// client's timeout bounds each request
	p, err := oidc.NewProvider(i.base, i.url)
	if err != nil {
		return nil, err
	}
	if err := p.Claims(&i.ends); err != nil {
		return nil, err
	}
	i.provider = p
	return p, nil
}

func (i *issuer) oauth(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{ClientID: i.conf.ClientID, ClientSecret: i.secret, Endpoint: p.Endpoint(), RedirectURL: i.redirect, Scopes: i.conf.Scopes}
}

// login is the sealed login cookie's content (veho-authentication.md §6.1).
type login struct {
	Issuer   string `json:"i"`
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Dest     string `json:"d"`
	Prev     string `json:"p,omitempty"` // the session being stepped up, hex of its hash
	Expires  int64  `json:"e"`
}

const loginAAD = "veho-ui-login/v1"

// cookieKey returns the cluster's login cookie key: read once, created by
// the first node that needs it, wrapped by the KEK.
func (s *Server) cookieKey(ctx context.Context) ([]byte, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.key != nil {
		return s.key, nil
	}
	for range 2 {
		var version int
		var wrapped []byte
		err := s.pool.QueryRow(ctx, "select kek_version, wrapped from veho.ui_key()").Scan(&version, &wrapped)
		if err == nil {
			key, err := s.o.KEK.UnwrapDEK(ctx, version, keyAAD(version), wrapped)
			if err != nil {
				return nil, fmt.Errorf("ui: the cookie key: %w", err)
			}
			s.key = key
			return key, nil
		}
		active, err := secrets.ActiveKEK(ctx, s.pool)
		if err != nil {
			return nil, err
		}
		key := make([]byte, 32)
		_, _ = rand.Read(key)
		w, err := s.o.KEK.WrapDEK(ctx, active, keyAAD(active), key)
		if err != nil {
			return nil, fmt.Errorf("ui: the cookie key: %w", err)
		}
		if _, err := s.pool.Exec(ctx, "select veho.ui_key_put($1, $2)", active, w); err != nil {
			return nil, fmt.Errorf("ui: the cookie key: %w", err)
		}
	}
	return nil, errors.New("ui: the cookie key cannot be stored")
}

func keyAAD(version int) []byte { return []byte("veho-ui-key/v1:" + strconv.Itoa(version)) }

// rewrapKey puts the cookie key under the active KEK, so that a retiring
// KEK can retire.
func (s *Server) rewrapKey(ctx context.Context) error {
	active, err := secrets.ActiveKEK(ctx, s.pool)
	if err != nil {
		return err
	}
	var version int
	var wrapped []byte
	if err := s.pool.QueryRow(ctx, "select kek_version, wrapped from veho.ui_key()").Scan(&version, &wrapped); err != nil || version == active {
		return nil //nolint:nilerr // no key yet: nothing to re-wrap
	}
	key, err := s.o.KEK.UnwrapDEK(ctx, version, keyAAD(version), wrapped)
	if err != nil {
		return err
	}
	defer clear(key)
	w, err := s.o.KEK.WrapDEK(ctx, active, keyAAD(active), key)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, "select veho.ui_key_rewrap($1, $2, $3)", version, active, w)
	return err
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// sealLogin seals l with key: base64url(nonce || AES-256-GCM).
func sealLogin(key []byte, l login) (string, error) {
	plain, err := json.Marshal(l)
	if err != nil {
		return "", err
	}
	aead, err := gcm(key)
	if err != nil {
		return "", err
	}
	n := make([]byte, aead.NonceSize())
	_, _ = rand.Read(n)
	return base64.RawURLEncoding.EncodeToString(aead.Seal(n, n, plain, []byte(loginAAD))), nil
}

var errLogin = errors.New("the sign-in has expired or is not valid")

// openLogin opens a sealed login cookie, refusing one that expired.
func openLogin(key []byte, v string, now time.Time) (login, error) {
	var l login
	b, err := base64.RawURLEncoding.DecodeString(v)
	if err != nil {
		return l, errLogin
	}
	aead, err := gcm(key)
	if err != nil {
		return l, err
	}
	if len(b) < aead.NonceSize()+aead.Overhead() {
		return l, errLogin
	}
	plain, err := aead.Open(nil, b[:aead.NonceSize()], b[aead.NonceSize():], []byte(loginAAD))
	if err != nil || json.Unmarshal(plain, &l) != nil || now.Unix() > l.Expires {
		return login{}, errLogin
	}
	return l, nil
}

// random is 32 random bytes, base64url.
func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func equal(a, b string) bool { return a != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// destination is where a login goes on: a path under /ui/, else the home
// page (AU-4, an open redirect).
func destination(d string) string {
	if !strings.HasPrefix(d, "/ui/") || strings.Contains(d, "//") || strings.ContainsAny(d, "\\") || len(d) > 1024 {
		return "/ui/"
	}
	for _, c := range d {
		if c < 0x20 || c == 0x7f {
			return "/ui/"
		}
	}
	u, err := url.Parse(d)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || !strings.HasPrefix(u.Path, "/ui/") || strings.Contains(u.Path, "/../") {
		return "/ui/"
	}
	return d
}

func clientIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

func setCookie(w http.ResponseWriter, name, value string, maxAge int, same http.SameSite) {
	// same is Lax (the login cookie) or Strict, never None
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: same}) //nolint:gosec // G124: see above
}

// loginPage is GET /ui/login: the issuers to choose from, or the only one.
func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	next := destination(r.URL.Query().Get("next"))
	names := s.names
	if s.o.Development {
		names = append(slices.Clone(names), localIssuer)
	}
	names = append(slices.Clone(names), s.o.Directories...)
	if len(names) == 1 {
		http.Redirect(w, r, "/ui/login/"+url.PathEscape(names[0])+"?next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}
	s.page(w, r, http.StatusOK, "login", Page{Title: "Sign in", Content: map[string]any{"Issuers": names, "Next": next}})
}

// loginStart is GET /ui/login/{issuer}: state, nonce and PKCE verifier in
// the sealed login cookie, nothing in the database, and off to the issuer.
func (s *Server) loginStart(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("issuer")
	if s.password(name) {
		s.localForm(w, r, name, "")
		return
	}
	is, ok := s.issuers[name]
	if !ok {
		s.message(w, r, http.StatusNotFound, "Sign in", "There is no such identity provider.")
		return
	}
	if !s.logins.Allow(clientIP(r), loginRate) {
		w.Header().Set("Retry-After", "60")
		s.message(w, r, http.StatusTooManyRequests, "Sign in", "Too many sign-ins from this address. Wait a minute and try again.")
		return
	}
	p, err := is.discover()
	if err != nil {
		slog.WarnContext(r.Context(), "ui: OIDC issuer unreachable", "issuer", is.url, "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "Sign in", "The identity provider cannot be reached. Try again later.")
		return
	}
	key, err := s.cookieKey(r.Context())
	if err != nil {
		slog.ErrorContext(r.Context(), "ui: login", "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "Sign in", "The sign-in cannot start now. Try again later.")
		return
	}
	l := login{Issuer: name, State: random(), Nonce: random(), Verifier: oauth2.GenerateVerifier(),
		Dest: destination(r.URL.Query().Get("next")), Expires: time.Now().Add(loginTTL).Unix()}
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" { // a step-up, from the UI's own page
		l.Prev = hex.EncodeToString(hash(c.Value))
	}
	sealed, err := sealLogin(key, l)
	if err != nil {
		slog.ErrorContext(r.Context(), "ui: login", "error", err)
		s.message(w, r, http.StatusInternalServerError, "Sign in", "The sign-in cannot start.")
		return
	}
	// Lax: the callback is a cross-site navigation, which a Strict cookie misses
	setCookie(w, loginCookie, sealed, int(loginTTL.Seconds()), http.SameSiteLaxMode)
	opts := []oauth2.AuthCodeOption{oidc.Nonce(l.Nonce), oauth2.S256ChallengeOption(l.Verifier)}
	if v := r.URL.Query().Get("acr_values"); v != "" && len(v) < 256 { // step-up (RFC 9470)
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", v), oauth2.SetAuthURLParam("max_age", "0"))
	}
	http.Redirect(w, r, is.oauth(p).AuthCodeURL(l.State, opts...), http.StatusSeeOther) //nolint:gosec // G710: the configured issuer's endpoint
}

// tokens are a session's OIDC tokens, sealed in its row.
type tokens struct {
	Access  string    `json:"a"`
	Refresh string    `json:"r,omitempty"`
	ID      string    `json:"i,omitempty"`
	Expiry  time.Time `json:"e"`
	// User is a password sign-in's username, the person's name in the header.
	User string `json:"u,omitempty"`
}

// callback is GET /ui/callback/{issuer} (veho-authentication.md §6.1).
func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	ctx, name, q := r.Context(), r.PathValue("issuer"), r.URL.Query()
	fail := func(status int, reason, text string) {
		setCookie(w, loginCookie, "", -1, http.SameSiteLaxMode)
		s.o.Audit.Emit(ctx, audit.Event{Action: "UI_LOGIN", Outcome: audit.Denied, ResourceType: "session",
			Details: map[string]string{"issuer": name, "reason": reason, "remote": clientIP(r)}})
		slog.InfoContext(ctx, "ui: login refused", "issuer", name, "reason", reason, "remote", clientIP(r))
		s.message(w, r, status, "Sign in", text)
	}
	is, ok := s.issuers[name]
	c, err := r.Cookie(loginCookie)
	if !ok || err != nil {
		fail(http.StatusBadRequest, "no login", "The sign-in has expired. Sign in again.")
		return
	}
	key, err := s.cookieKey(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "ui: callback", "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "Sign in", "The sign-in cannot complete now. Try again later.")
		return
	}
	l, err := openLogin(key, c.Value, time.Now())
	switch {
	case err != nil:
		fail(http.StatusBadRequest, "login cookie", "The sign-in has expired. Sign in again.")
		return
	case l.Issuer != name: // one path per issuer (AU-3)
		fail(http.StatusBadRequest, "issuer mix-up", "The sign-in came back from another identity provider. Sign in again.")
		return
	case !equal(q.Get("state"), l.State):
		fail(http.StatusBadRequest, "state", "The sign-in is not valid. Sign in again.")
		return
	case q.Has("iss") && q.Get("iss") != is.url: // RFC 9207
		fail(http.StatusBadRequest, "iss", "The sign-in came back from another identity provider. Sign in again.")
		return
	case q.Get("error") != "":
		fail(http.StatusUnauthorized, "refused by the issuer", "The identity provider did not sign you in.")
		return
	}
	p, err := is.discover()
	if err != nil {
		s.message(w, r, http.StatusServiceUnavailable, "Sign in", "The identity provider cannot be reached. Try again later.")
		return
	}
	ictx := is.with(ctx)
	tok, err := is.oauth(p).Exchange(ictx, q.Get("code"), oauth2.VerifierOption(l.Verifier))
	if err != nil {
		// the issuer's error code and description, never the request's
		var re *oauth2.RetrieveError
		if errors.As(err, &re) {
			slog.WarnContext(ctx, "ui: the issuer refused the code", "issuer", name, "error", re.ErrorCode, "description", re.ErrorDescription, "status", re.Response.StatusCode)
		} else {
			slog.WarnContext(ctx, "ui: the code exchange failed", "issuer", name, "error", err)
		}
		fail(http.StatusUnauthorized, "code exchange", "The sign-in could not be completed. Sign in again.")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := p.Verifier(&oidc.Config{ClientID: is.conf.ClientID}).Verify(ictx, raw)
	if err != nil || !equal(idt.Nonce, l.Nonce) {
		fail(http.StatusUnauthorized, "ID token", "The sign-in could not be verified. Sign in again.")
		return
	}
	// the access token, as the API verifies it: same subject, entitlements
	who, err := vehov1.NewIdentityServiceClient(s.conn).WhoAmI(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tok.AccessToken,
		"x-forwarded-for", clientIP(r)), &vehov1.WhoAmIRequest{})
	switch {
	case err != nil:
		fail(http.StatusUnauthorized, "access token", "The sign-in was refused. Sign in again.")
		return
	case who.GetIssuer() != is.url || who.GetSubject() != idt.Subject:
		fail(http.StatusUnauthorized, "subject", "The sign-in could not be verified. Sign in again.")
		return
	case len(who.GetTenants()) == 0:
		fail(http.StatusForbidden, "no entitlement", "You are signed in at the identity provider, but you may not use veho. Ask an administrator for access.")
		return
	}
	var claims struct {
		SID string `json:"sid"`
	}
	_ = idt.Claims(&claims)
	t := tokens{Access: tok.AccessToken, Refresh: tok.RefreshToken, ID: raw, Expiry: tok.Expiry}
	cookie := random()
	if err := s.createSession(ctx, cookie, name, who, claims.SID, t, r); err != nil {
		slog.ErrorContext(ctx, "ui: create a session", "error", err)
		s.message(w, r, http.StatusServiceUnavailable, "Sign in", "The session cannot be created. Try again later.")
		return
	}
	s.o.Audit.Emit(ctx, audit.Event{Action: "UI_LOGIN", Outcome: audit.Success, Principal: who.GetName(), ResourceType: "session",
		Details: map[string]string{"issuer": name, "remote": clientIP(r)}})
	setCookie(w, sessionCookie, cookie, 0, http.SameSiteStrictMode)
	setCookie(w, loginCookie, "", -1, http.SameSiteLaxMode)
	dest := l.Dest
	if c := s.handOver(ctx, l.Prev, who); c.Tenant != "" {
		if err := s.setTenant(ctx, hash(cookie), c); err != nil {
			slog.ErrorContext(ctx, "ui: set the tenant", "error", err)
		}
	} else if cs := choices(who); len(cs) == 1 {
		if err := s.setTenant(ctx, hash(cookie), cs[0]); err != nil {
			slog.ErrorContext(ctx, "ui: set the tenant", "error", err)
		}
	} else {
		dest = "/ui/tenant?next=" + url.QueryEscape(dest)
	}
	// 200 and a page that navigates on: a redirect would still be the
	// cross-site navigation, without the new Strict cookie (§6.1 step 6)
	s.page(w, r, http.StatusOK, "continue", Page{Title: "Signed in", Redirect: dest})
}

// createSession stores a new session: the cookie's SHA-256, the tokens
// sealed under the active KEK, bound to the session.
func (s *Server) createSession(ctx context.Context, cookie, iss string, who *vehov1.Identity, sid string, t tokens, r *http.Request) error {
	h := hash(cookie)
	sealed, dek, v, err := s.seal(ctx, h, t)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, "select veho.ui_session_create($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
		h, iss, who.GetName(), who.GetSubject(), sid, sealed, dek, v, clientIP(r), r.UserAgent())
	return err
}

const sessionLabel = "veho-ui-session/v1"

func (s *Server) seal(ctx context.Context, h []byte, t tokens) (sealed, dek []byte, kekVersion int, err error) {
	plain, err := json.Marshal(t)
	if err != nil {
		return nil, nil, 0, err
	}
	defer clear(plain)
	if kekVersion, err = secrets.ActiveKEK(ctx, s.pool); err != nil {
		return nil, nil, 0, err
	}
	dek, sealed, err = secrets.Seal(ctx, s.o.KEK, kekVersion, sessionLabel, h, plain)
	return sealed, dek, kekVersion, err
}

func (s *Server) open(ctx context.Context, h, sealed, dek []byte, kekVersion int) (tokens, error) {
	var t tokens
	plain, err := secrets.Open(ctx, s.o.KEK, kekVersion, sessionLabel, h, dek, sealed)
	if err != nil {
		return t, err
	}
	defer clear(plain)
	err = json.Unmarshal(plain, &t)
	return t, err
}

// backchannelLogout is POST /ui/backchannel-logout/{issuer}: the issuer
// ends its sessions by sid, or all of a subject's (OIDC Back-Channel Logout
// 1.0). No cookie, no CSRF: the logout token is the credential.
func (s *Server) backchannelLogout(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	is, ok := s.issuers[r.PathValue("issuer")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	bad := func(reason string) {
		slog.InfoContext(ctx, "ui: back-channel logout refused", "issuer", is.conf.Name, "reason", reason)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_request"}`))
	}
	p, err := is.discover()
	if err != nil {
		http.Error(w, "the issuer cannot be reached", http.StatusServiceUnavailable)
		return
	}
	tok, err := p.Verifier(&oidc.Config{ClientID: is.conf.ClientID}).Verify(is.with(ctx), r.PostFormValue("logout_token"))
	if err != nil {
		bad("token")
		return
	}
	var c struct {
		SID    string                     `json:"sid"`
		Nonce  *string                    `json:"nonce"`
		Events map[string]json.RawMessage `json:"events"`
	}
	if err := tok.Claims(&c); err != nil || c.Nonce != nil || c.Events["http://schemas.openid.net/event/backchannel-logout"] == nil ||
		c.SID == "" && tok.Subject == "" {
		bad("claims")
		return
	}
	var n int64
	if err := s.pool.QueryRow(ctx, "select veho.ui_session_logout($1, $2, $3)", is.conf.Name, c.SID, tok.Subject).Scan(&n); err != nil {
		slog.ErrorContext(ctx, "ui: back-channel logout", "error", err)
		http.Error(w, "the sessions cannot be ended", http.StatusServiceUnavailable)
		return
	}
	s.o.Audit.Emit(ctx, audit.Event{Action: "UI_SESSION_ENDED", Outcome: audit.Success, ResourceType: "session",
		Details: map[string]any{"issuer": is.conf.Name, "reason": "back-channel logout", "sessions": n}})
	w.WriteHeader(http.StatusOK)
}

// handOver ends the session a step-up replaces, the same person's, and
// returns its tenant and role if the person may still choose them; an
// empty choice otherwise.
func (s *Server) handOver(ctx context.Context, prev string, who *vehov1.Identity) choice {
	h, err := hex.DecodeString(prev)
	if prev == "" || err != nil {
		return choice{}
	}
	ss := s.o.Config.Session
	var identity string
	var tenant, role *string
	if err := s.pool.QueryRow(ctx, "select identity, tenant, role from veho.ui_session_use($1, $2, $3)", h, ss.Idle, ss.Absolute).Scan(&identity, &tenant, &role); err != nil ||
		identity != who.GetName() {
		return choice{}
	}
	if _, err := s.pool.Exec(ctx, "select veho.ui_session_end($1, $2)", h, identity); err != nil {
		slog.WarnContext(ctx, "ui: end the session stepped up", "error", err)
	}
	if tenant == nil || role == nil {
		return choice{}
	}
	c := choice{*tenant, *role}
	if slices.Contains(choices(who), c) {
		return c
	}
	return choice{}
}
