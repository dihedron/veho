// Package oci is the oci driver (.specs/veho-oci.md): an OCI registry as a
// source and a destination of OCI images, whose graph pkg/oci walks. Blobs
// are read by range and written as chunked, resumable upload sessions;
// manifests are read and written whole; index.json tags the destination.
package oci

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dihedron/veho/internal/netguard"
	"github.com/dihedron/veho/pkg/oci"
	"github.com/dihedron/veho/pkg/plugin"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

const (
	dialTimeout   = 30 * time.Second
	headerTimeout = 2 * time.Minute
)

// Driver is the oci driver under one platform's settings.
type Driver struct {
	guard     *netguard.Guard
	proxy     *netguard.Proxy // the operator's, or nil
	plaintext bool
}

type settings struct {
	AllowCIDRs []string                `json:"allow_cidrs"`
	Plaintext  bool                    `json:"plaintext"`
	Proxy      *netguard.ProxySettings `json:"proxy"`
}

// Factory builds the driver from its settings: allow_cidrs, plaintext and
// proxy (veho-oci.md §2).
func Factory(raw json.RawMessage) (plugin.Driver, error) {
	var s settings
	if err := plugin.DecodeSettings(raw, &s); err != nil {
		return nil, fmt.Errorf("oci: %w", err)
	}
	g, err := netguard.New(s.AllowCIDRs)
	if err != nil {
		return nil, fmt.Errorf("oci: %w", err)
	}
	p, err := netguard.NewProxy(s.Proxy)
	if err != nil {
		return nil, fmt.Errorf("oci: %w", err)
	}
	return Driver{guard: g, proxy: p, plaintext: s.Plaintext}, nil
}

func (Driver) Name() string      { return "oci" }
func (Driver) Schemes() []string { return []string{"oci"} }

// Capabilities: chunks in order (an upload session), resumable from its
// URL; keys are an OCI layout's.
func (Driver) Capabilities() plugin.Capabilities {
	return plugin.Capabilities{Source: true, Sink: true, RangeRead: true, ResumableUpload: true, Keys: plugin.KeysOCI,
		NativeChecksum: []string{"sha256"}, ResumableFrom: oci.MaxManifest + 1}
}

//go:embed schema.json
var schema []byte

func (Driver) ConfigSchema() []byte { return schema }

// ParseRef takes oci://<repository>(:<tag>|@<digest>).
func (Driver) ParseRef(u string) (plugin.Ref, error) {
	rest, ok := strings.CutPrefix(u, "oci://")
	if !ok || rest == "" {
		return plugin.Ref{}, plugin.Wrapf(plugin.Permanent, "oci: %q: want oci://<repository>:<tag>", u)
	}
	return plugin.Ref{Key: rest}, nil
}

type config struct {
	URL         string   `json:"url"`
	CACert      string   `json:"ca_cert"`
	TokenRealms []string `json:"token_realms"`
}

// endpoint is a parsed configuration.
type endpoint struct {
	base   *url.URL
	roots  *x509.CertPool
	realms []string
}

func (d Driver) parse(raw plugin.Config) (endpoint, error) {
	var cfg config
	if err := plugin.DecodeSettings(raw, &cfg); err != nil {
		return endpoint{}, plugin.Wrapf(plugin.Permanent, "oci: %v", err)
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return endpoint{}, plugin.Wrapf(plugin.Permanent, "oci: url: want https://<host>[:<port>], without a path, user, query or fragment")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !d.plaintext) {
		return endpoint{}, plugin.Wrapf(plugin.Permanent, "oci: url: https only (http needs the driver's plaintext setting)")
	}
	u.Path = ""
	for _, r := range cfg.TokenRealms {
		ru, err := url.Parse(r)
		if err != nil || ru.Host == "" || ru.User != nil || (ru.Scheme != "https" && (ru.Scheme != "http" || !d.plaintext)) {
			return endpoint{}, plugin.Wrapf(plugin.Permanent, "oci: token_realms: %q: want an https URL", r)
		}
	}
	var roots *x509.CertPool
	if cfg.CACert != "" {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(cfg.CACert)) {
			return endpoint{}, plugin.Wrapf(plugin.Permanent, "oci: ca_cert: no PEM certificate")
		}
	}
	return endpoint{base: u, roots: roots, realms: cfg.TokenRealms}, nil
}

// CheckConfig is what Open checks before the credentials (PLG-10).
func (d Driver) CheckConfig(_ context.Context, raw plugin.Config) error {
	_, err := d.parse(raw)
	return err
}

// Open checks the configuration and the credentials: a username and
// password, a token, or none.
func (d Driver) Open(_ context.Context, raw plugin.Config, creds plugin.Credentials) (plugin.Client, error) {
	ep, err := d.parse(raw)
	if err != nil {
		return nil, err
	}
	auth := authn.Anonymous
	switch {
	case len(creds) == 0:
	case len(creds) == 2 && creds["username"] != "" && creds["password"] != "":
		auth = authn.FromConfig(authn.AuthConfig{Username: creds["username"], Password: creds["password"]})
	case len(creds) == 1 && creds["token"] != "":
		auth = authn.FromConfig(authn.AuthConfig{RegistryToken: creds["token"]})
	default:
		return nil, plugin.Wrapf(plugin.Permanent, "oci: credentials: username and password, a token, or none")
	}
	var opts []name.Option
	if ep.base.Scheme == "http" {
		opts = append(opts, name.Insecure)
	}
	reg, err := name.NewRegistry(ep.base.Host, opts...)
	if err != nil {
		return nil, plugin.Wrapf(plugin.Permanent, "oci: url: %v", err)
	}
	base := &http.Transport{
		TLSClientConfig:       &tls.Config{RootCAs: ep.roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: headerTimeout,
	}
	d.proxy.Apply(base, d.guard, dialTimeout) // the dial guard on every connection (OCI-1)
	return &client{reg: reg, base: ep.base, auth: auth,
		next: &guard{next: base, host: ep.base.Host, realms: ep.realms}, rts: map[string]http.RoundTripper{}}, nil
}

// client is the driver bound to one registry.
type client struct {
	reg  name.Registry
	base *url.URL
	auth authn.Authenticator
	next http.RoundTripper // the guard over the connections

	mu  sync.Mutex
	rts map[string]http.RoundTripper // by repository and access
}

func (*client) Close() error { return nil }

// rt is the authenticated transport for a repository, pull or push.
func (c *client) rt(ctx context.Context, repo string, push bool) (http.RoundTripper, error) {
	key := repo + map[bool]string{false: "#pull", true: "#push"}[push]
	c.mu.Lock()
	defer c.mu.Unlock()
	if rt, ok := c.rts[key]; ok {
		return rt, nil
	}
	r := c.reg.Repo(repo)
	scope := r.Scope(transport.PullScope)
	if push {
		scope = r.Scope(transport.PushScope)
	}
	rt, err := transport.NewWithContext(ctx, c.reg, c.auth, c.next, []string{scope})
	if err != nil {
		return nil, classify("authenticate", err)
	}
	c.rts[key] = rt
	return rt, nil
}

// guard keeps credentials on the registry and its token realms, and
// follows redirects only for blob reads (OCI-1, OCI-2).
type guard struct {
	next   http.RoundTripper
	host   string
	realms []string
}

func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if prev := req.Response; prev != nil { // a redirect
		if prev.Request.Method != http.MethodGet || !strings.Contains(prev.Request.URL.Path, "/blobs/") {
			return nil, plugin.Wrapf(plugin.Permanent, "oci: a redirect of %s %s refused", prev.Request.Method, prev.Request.URL.Path)
		}
		if req.URL.Host != g.host {
			req = req.Clone(req.Context())
			req.Header.Del("Authorization")
		}
		return g.next.RoundTrip(req)
	}
	if req.URL.Host == g.host {
		return g.next.RoundTrip(req)
	}
	for _, r := range g.realms {
		if strings.HasPrefix(req.URL.String(), r) {
			return g.next.RoundTrip(req)
		}
	}
	return nil, plugin.Wrapf(plugin.Permanent, "oci: %s is not the registry nor one of its token_realms", req.URL.Host)
}

// classify gives an error its class: a registry's status, the guard's, or
// the network's.
func classify(op string, err error) error {
	if err == nil {
		return nil
	}
	if plugin.ClassOf(err) != plugin.Unknown { // the guard's, or ours
		return err
	}
	if te, ok := errors.AsType[*transport.Error](err); ok {
		return statusError(op, te.StatusCode, te.Error())
	}
	if c := netguard.Classified("oci", err); c != nil {
		return c
	}
	return plugin.Wrapf(plugin.Transient, "oci: %s: %v", op, err)
}

// statusError is the class of a registry's answer.
func statusError(op string, code int, msg string) error {
	switch {
	case code == http.StatusNotFound:
		return fmt.Errorf("oci: %s: %w", op, plugin.ErrNotFound)
	case code == http.StatusTooManyRequests || code >= 500 || code == http.StatusRequestTimeout:
		return plugin.Wrapf(plugin.Transient, "oci: %s: %d %s", op, code, msg)
	case code == http.StatusRequestedRangeNotSatisfiable:
		return plugin.Wrapf(plugin.ResumeInvalid, "oci: %s: %d %s", op, code, msg)
	}
	return plugin.Wrapf(plugin.Permanent, "oci: %s: %d %s", op, code, msg)
}
