// Package config loads and checks veho.yaml, the configuration of veho serve
// (.specs/veho-engine.md §2). Adapted from ligo 9f11da9 (internal/config):
// the same strict decoding, defaults and fail-fast validation.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/dihedron/veho/internal/secrets"
	"go.yaml.in/yaml/v3"
)

// Config is veho.yaml.
type Config struct {
	// Mode is the deployment mode (veho-deployment-modes.md §3): full
	// (the default), single or development.
	Mode          Mode          `yaml:"mode"`
	Development   Development   `yaml:"development"`
	Node          Node          `yaml:"node"`
	Database      Database      `yaml:"database"`
	Secrets       Secrets       `yaml:"secrets"`
	Audit         Audit         `yaml:"audit"`
	Engine        Engine        `yaml:"engine"`
	Housekeeping  Housekeeping  `yaml:"housekeeping"`
	Drivers       []Driver      `yaml:"drivers"`
	Metrics       Metrics       `yaml:"metrics"`
	API           API           `yaml:"api"`
	Checks        Checks        `yaml:"checks"`
	Notifications Notifications `yaml:"notifications"`
	NetworkChecks NetworkChecks `yaml:"network_checks"`
	UI            UI            `yaml:"ui"`
}

// Mode is a deployment mode (veho-deployment-modes.md §3).
type Mode string

// The deployment modes.
const (
	ModeFull        Mode = "full"
	ModeSingle      Mode = "single"
	ModeDevelopment Mode = "development"
)

// Many is true when the mode allows several nodes (full only).
func (m Mode) Many() bool { return m == ModeFull }

// Development is the development mode's own setting.
type Development struct {
	// AllowRemote lets api.listen be other than a loopback address.
	AllowRemote bool `yaml:"allow_remote"`
}

// UI is the Web UI (veho-webui.md §6), served under /ui/ on api.listen.
type UI struct {
	Enabled bool `yaml:"enabled"`
	// ExternalOrigin is the origin people use (https://host[:port]), for
	// the redirect URIs and the CSRF origin check.
	ExternalOrigin string     `yaml:"external_origin"`
	Issuers        []UIIssuer `yaml:"issuers"`
	Session        UISession  `yaml:"session"`
}

// UIIssuer is the UI's confidential client at an issuer of api.oidc, which
// verifies its access tokens as any other.
type UIIssuer struct {
	// Name is the name of an api.oidc issuer.
	Name     string `yaml:"name"`
	ClientID string `yaml:"client_id"`
	// ClientSecretFile holds the client secret (0600 or tighter).
	ClientSecretFile string   `yaml:"client_secret_file"`
	Scopes           []string `yaml:"scopes"`
}

// UISession bounds the UI's sessions.
type UISession struct {
	Idle     time.Duration `yaml:"idle"`
	Absolute time.Duration `yaml:"absolute"`
}

// NetworkChecks are the periodic checks of the endpoints' network flows
// (veho-network-checks.md §11): every Interval (0: none), at most PerPass
// endpoints per housekeeping pass.
type NetworkChecks struct {
	Interval *time.Duration `yaml:"interval"`
	PerPass  int            `yaml:"per_pass"`
}

// Notifications are the webhooks (veho-webhooks.md): off unless enabled.
// AllowCIDRs open private ranges to deliveries (never the metadata
// addresses); the retentions are of the outbox, 0 purging at once.
type Notifications struct {
	Enabled            bool           `yaml:"enabled"`
	AllowCIDRs         []string       `yaml:"allow_cidrs"`
	DeliveredRetention *time.Duration `yaml:"delivered_retention"`
	AbandonedRetention *time.Duration `yaml:"abandoned_retention"`
}

// Checks are the severities of the start-up checks (veho-store.md §7):
// refuse (the node does not start) or warn (it logs and starts). The schema
// version always refuses.
type Checks struct {
	Primary           string        `yaml:"primary"`
	SynchronousCommit string        `yaml:"synchronous_commit"`
	Quorum            string        `yaml:"quorum"`
	Clock             string        `yaml:"clock"`
	MaxClockOffset    time.Duration `yaml:"max_clock_offset"`
}

// API is the API's listener (veho-api-server.md §2, §7).
type API struct {
	Listen     string    `yaml:"listen"`
	TLS        TLS       `yaml:"tls"`
	MaxWatches int       `yaml:"max_watches"`
	OIDC       []OIDC    `yaml:"oidc"`
	LDAP       []LDAP    `yaml:"ldap"`
	SPIFFE     SPIFFE    `yaml:"spiffe"`
	RateLimit  RateLimit `yaml:"rate_limit"`
	Keys       Keys      `yaml:"keys"`
	// AdvertiseURL is how the other nodes reach this one's API
	// (https://host:port); without it, no call is forwarded to it.
	AdvertiseURL string  `yaml:"advertise_url"`
	Forward      Forward `yaml:"forward"`
}

// Forward is the forwarding of API calls to the node nearest the primary
// (veho-forwarding.md): on when PeerCAFile, the CA of the nodes' API
// certificates, is set.
type Forward struct {
	PeerCAFile string `yaml:"peer_ca_file"`
}

// Keys bounds the lifetime of API keys (veho-authentication.md §8.3): a key
// created without an expiry gets DefaultLifetime, and none may outlive
// MaxLifetime.
type Keys struct {
	DefaultLifetime time.Duration `yaml:"default_lifetime"`
	MaxLifetime     time.Duration `yaml:"max_lifetime"`
}

// RateLimit is the API's rate limits (§5.2).
type RateLimit struct {
	TenantPerSecond    float64 `yaml:"tenant_per_second"`
	PrincipalPerSecond float64 `yaml:"principal_per_second"`
	// Burst is a multiple of the rate; default 2.
	Burst             float64 `yaml:"burst"`
	FailuresPerMinute float64 `yaml:"failures_per_minute"`
}

// OIDC is an issuer whose bearer tokens the API accepts (§4.4).
type OIDC struct {
	// Name names the issuer to the CLI (veho auth login --issuer) and in
	// the UI's callback path: [a-z0-9-], unique.
	Name        string `yaml:"name"`
	Issuer      string `yaml:"issuer"`
	Audience    string `yaml:"audience"`
	GroupsClaim string `yaml:"groups_claim"`
	// CAFile verifies the issuer's TLS; empty, the system's roots.
	CAFile string `yaml:"ca_file"`
	// MaxTokenLifetime bounds the lifetime of a token, from its iat to its
	// exp (veho-authentication.md §5).
	MaxTokenLifetime time.Duration `yaml:"max_token_lifetime"`
	// CLIClientID is the public client of veho auth login; without it the
	// CLI is not offered this issuer (veho-authentication.md §7).
	CLIClientID string `yaml:"cli_client_id"`
	// Scopes are asked for at login; default openid offline_access.
	Scopes []string `yaml:"scopes"`
	// StepUp, when set, is what the sensitive methods need of a token of
	// this issuer (§5, RFC 9470).
	StepUp *StepUp `yaml:"step_up"`
}

// LDAP is a directory people sign in to by password, in modes full and
// single (veho-deployment-modes.md §6): an issuer of its own, by Name.
type LDAP struct {
	// Name is the issuer of its identities, ldap:<name>#<id>: [a-z0-9-],
	// unique among api.oidc and api.ldap, and not "local".
	Name string `yaml:"name"`
	// URL is ldaps://host[:port], or ldap://host[:port] with StartTLS.
	URL      string `yaml:"url"`
	StartTLS bool   `yaml:"start_tls"`
	// CAFile verifies the directory's certificate; empty, the system's roots.
	CAFile string `yaml:"ca_file"`
	// BindDN and the file of its password (mode 0600): the service account
	// that searches.
	BindDN           string `yaml:"bind_dn"`
	BindPasswordFile string `yaml:"bind_password_file"`
	UserBase         string `yaml:"user_base"`
	// UserFilter finds the entry of {username}, escaped (RFC 4515).
	UserFilter string `yaml:"user_filter"`
	// IDAttribute is the entry's stable identifier; default entryUUID.
	IDAttribute string `yaml:"id_attribute"`
	// GroupBase, empty: no groups. GroupFilter finds the groups of {dn}
	// (or {username}); default (member={dn}). GroupAttribute names a group;
	// default cn.
	GroupBase      string        `yaml:"group_base"`
	GroupFilter    string        `yaml:"group_filter"`
	GroupAttribute string        `yaml:"group_attribute"`
	Timeout        time.Duration `yaml:"timeout"`
}

// StepUp is a token's acr, one of ACRValues, and its auth_time, at most
// MaxAge old.
type StepUp struct {
	ACRValues []string      `yaml:"acr_values"`
	MaxAge    time.Duration `yaml:"max_age"`
}

// SPIFFE is the trust domains whose SVIDs the API accepts, the node's own
// and the federated ones (veho-authentication.md §8.1); none turns SPIFFE
// off. Audience is the JWT-SVIDs' audience.
type SPIFFE struct {
	TrustDomains []TrustDomain `yaml:"trust_domains"`
	Audience     string        `yaml:"audience"`
}

// TrustDomain is a trust domain and its bundles: an SVID is verified
// against its own domain's bundle only (AU-12).
type TrustDomain struct {
	Name           string `yaml:"name"`
	X509BundleFile string `yaml:"x509_bundle_file"`
	JWTBundleFile  string `yaml:"jwt_bundle_file"`
}

// TLS names the certificate and key files of a listener.
type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// Node is this node: its executor ID and its location.
type Node struct {
	ID     string `yaml:"id"`
	Region string `yaml:"region"`
}

// Database names the environment variables of the three DSNs; a DSN never
// appears in the file.
type Database struct {
	API    DSN `yaml:"api"`
	Worker DSN `yaml:"worker"`
	DBOS   DSN `yaml:"dbos"`
}

// DSN is the name of the environment variable that holds a DSN.
type DSN struct {
	Env string `yaml:"dsn_env"`
}

// Secrets locates the unwrap key (veho-secrets.md §3).
type Secrets struct {
	UnwrapKey string `yaml:"unwrap_key"`
}

// Audit chooses the audit sink (veho-audit.md §3).
type Audit struct {
	Sink string `yaml:"sink"`
}

// Engine tunes the workflows.
type Engine struct {
	Heartbeat     time.Duration `yaml:"heartbeat"`
	LeaseTTL      time.Duration `yaml:"lease_ttl"`
	PartSizeMiB   int           `yaml:"part_size_mib"`
	PartsInFlight int           `yaml:"parts_in_flight"`
	JobWindow     int           `yaml:"job_window"`
	// ResolveTimeout bounds the expansion of a job's source into its
	// objects (veho-multi-object.md §4.1, MO-2).
	ResolveTimeout time.Duration `yaml:"resolve_timeout"`
	// PartMemoryMiB bounds the parts this node holds at once, across all its
	// transfers (NFR-5): a part waits for room before it is read.
	PartMemoryMiB     int `yaml:"part_memory_mib"`
	WorkerConcurrency int `yaml:"worker_concurrency"`
	TenantConcurrency int `yaml:"tenant_concurrency"`
}

// Housekeeping tunes the loop and the retention (veho-audit-housekeeping.md
// §3); a retention of 0 keeps everything, an unset one is the default.
type Housekeeping struct {
	Interval          time.Duration  `yaml:"interval"`
	WorkflowRetention *time.Duration `yaml:"workflow_retention"`
	JobsRetention     *time.Duration `yaml:"jobs_retention"`
}

// validDriverName is a driver's name, also the suffix of its plugin binary.
var validDriverName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// issuerName is an OIDC issuer's name (api.oidc[].name).
var issuerName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Driver enables a storage driver (veho-plugin-distribution.md §2): a
// built-in one, a plugin installed from its package (no Path), or a plugin
// pinned by Path and SHA256. A driver not listed is not available. Key
// names the key file whose keys sign an installed plugin's manifest;
// empty is the release's.
type Driver struct {
	Name     string         `yaml:"name"`
	Key      string         `yaml:"key"`
	Path     string         `yaml:"path"`
	SHA256   string         `yaml:"sha256"`
	Settings map[string]any `yaml:"settings"`
}

// Metrics is the Prometheus listener; empty turns it off.
type Metrics struct {
	Listen string `yaml:"listen"`
}

// Load reads, completes and checks the file at path, and returns it with the
// SHA-256 of its bytes, which the node logs at start (T-24).
func Load(path string) (*Config, string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the path is the operator's
	if err != nil {
		return nil, "", fmt.Errorf("config: %w", err)
	}
	c, err := Parse(data)
	if err != nil {
		return nil, "", fmt.Errorf("config: %s: %w", path, err)
	}
	sum := sha256.Sum256(data)
	return c, hex.EncodeToString(sum[:]), nil
}

// Parse decodes data, refusing unknown keys, fills the defaults and checks
// the result.
func Parse(data []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, err
	}
	if err := c.complete(); err != nil {
		return nil, err
	}
	return &c, c.validate()
}

func (c *Config) complete() error {
	if c.Node.ID == "" {
		host, err := os.Hostname()
		if err != nil {
			return fmt.Errorf("node.id: %w", err)
		}
		c.Node.ID = host
	}
	set := func(s *string, v string) {
		if *s == "" {
			*s = v
		}
	}
	setD := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	setI := func(i *int, v int) {
		if *i == 0 {
			*i = v
		}
	}
	set(&c.Database.API.Env, "VEHO_API_DATABASE_URL")
	set(&c.Database.Worker.Env, "VEHO_WORKER_DATABASE_URL")
	set(&c.Database.DBOS.Env, "VEHO_DBOS_DATABASE_URL")
	set(&c.Audit.Sink, "syslog")
	set(&c.Metrics.Listen, "127.0.0.1:9464")
	if c.Mode == "" {
		c.Mode = ModeFull
	}
	for _, s := range []*string{&c.Checks.Primary, &c.Checks.SynchronousCommit, &c.Checks.Quorum, &c.Checks.Clock} {
		set(s, "refuse")
	}
	if !c.Mode.Many() {
		c.Checks.Quorum = "warn" // one PostgreSQL has no standby (veho-deployment-modes.md §3)
	}
	set(&c.API.Listen, ":8443")
	setI(&c.API.MaxWatches, 1000)
	setF := func(f *float64, v float64) {
		if *f == 0 {
			*f = v
		}
	}
	setF(&c.API.RateLimit.TenantPerSecond, 50)
	setF(&c.API.RateLimit.PrincipalPerSecond, 20)
	setF(&c.API.RateLimit.Burst, 2)
	setF(&c.API.RateLimit.FailuresPerMinute, 30)
	setD(&c.API.Keys.DefaultLifetime, 90*24*time.Hour)
	setD(&c.API.Keys.MaxLifetime, 90*24*time.Hour)
	setD(&c.Engine.Heartbeat, 10*time.Second)
	setD(&c.Engine.LeaseTTL, 60*time.Second)
	setI(&c.Engine.PartSizeMiB, 64)
	setI(&c.Engine.PartsInFlight, 4)
	setI(&c.Engine.JobWindow, 64)
	setD(&c.Engine.ResolveTimeout, 5*time.Minute)
	setI(&c.Engine.PartMemoryMiB, 1024)
	setD(&c.Checks.MaxClockOffset, time.Second)
	setI(&c.Engine.WorkerConcurrency, 16)
	setI(&c.Engine.TenantConcurrency, 4)
	setD(&c.Housekeeping.Interval, 30*time.Second)
	setP := func(d **time.Duration, v time.Duration) {
		if *d == nil {
			*d = &v
		}
	}
	setP(&c.Housekeeping.WorkflowRetention, 168*time.Hour)
	setP(&c.NetworkChecks.Interval, 24*time.Hour)
	setI(&c.NetworkChecks.PerPass, 20)
	setP(&c.Housekeeping.JobsRetention, 90*24*time.Hour)
	setP(&c.Notifications.DeliveredRetention, 24*time.Hour)
	setP(&c.Notifications.AbandonedRetention, 720*time.Hour)
	setD(&c.UI.Session.Idle, 30*time.Minute)
	setD(&c.UI.Session.Absolute, 8*time.Hour)
	return nil
}

// minRetention is the smallest retention accepted (HK-3), so that a typo
// cannot empty a table.
const minRetention = 24 * time.Hour

func (c *Config) validate() error {
	var errs []error
	check := func(ok bool, format string, args ...any) {
		if !ok {
			errs = append(errs, fmt.Errorf(format, args...))
		}
	}
	check(c.Node.Region != "", "node.region is required")
	errs = append(errs, c.validateMode()...)
	if _, err := secrets.ParseSource(c.Secrets.UnwrapKey); err != nil {
		errs = append(errs, fmt.Errorf("secrets.unwrap_key: %w", err))
	}
	check(c.Audit.Sink == "syslog" || c.Audit.Sink == "stderr", "audit.sink %q: want syslog or stderr", c.Audit.Sink)
	e := c.Engine
	check(e.Heartbeat > 0, "engine.heartbeat must be positive")
	check(e.LeaseTTL >= 3*e.Heartbeat, "engine.lease_ttl (%v) must be at least three heartbeats (%v)", e.LeaseTTL, 3*e.Heartbeat)
	check(e.PartSizeMiB >= 5 && e.PartSizeMiB <= 512, "engine.part_size_mib %d: want 5 to 512", e.PartSizeMiB)
	check(e.PartsInFlight >= 1 && e.PartsInFlight <= 64, "engine.parts_in_flight %d: want 1 to 64", e.PartsInFlight)
	check(e.JobWindow >= 1 && e.JobWindow <= 1024, "engine.job_window %d: want 1 to 1024", e.JobWindow)
	check(e.ResolveTimeout >= time.Second && e.ResolveTimeout <= time.Hour, "engine.resolve_timeout %v: want 1s to 1h", e.ResolveTimeout)
	check(e.PartMemoryMiB >= e.PartSizeMiB, "engine.part_memory_mib %d: want at least engine.part_size_mib (%d)", e.PartMemoryMiB, e.PartSizeMiB)
	check(e.WorkerConcurrency >= 1, "engine.worker_concurrency must be positive")
	check(e.TenantConcurrency >= 1 && e.TenantConcurrency <= e.WorkerConcurrency, "engine.tenant_concurrency %d: want 1 to worker_concurrency", e.TenantConcurrency)
	for name, sev := range map[string]string{"primary": c.Checks.Primary, "synchronous_commit": c.Checks.SynchronousCommit,
		"quorum": c.Checks.Quorum, "clock": c.Checks.Clock} {
		check(sev == "refuse" || sev == "warn", "checks.%s %q: want refuse or warn", name, sev)
	}
	check(c.Checks.MaxClockOffset > 0, "checks.max_clock_offset must be positive")
	h := c.Housekeeping
	check(h.Interval > 0, "housekeeping.interval must be positive")
	for name, d := range map[string]time.Duration{"workflow_retention": *h.WorkflowRetention, "jobs_retention": *h.JobsRetention} {
		check(d == 0 || d >= minRetention, "housekeeping.%s %v: want 0 (keep) or at least %v", name, d, minRetention)
	}
	nc := c.NetworkChecks
	check(*nc.Interval == 0 || *nc.Interval >= time.Hour, "network_checks.interval %v: want 0 (off) or at least 1h", *nc.Interval)
	check(nc.PerPass >= 1 && nc.PerPass <= 1000, "network_checks.per_pass %d: want 1 to 1000", nc.PerPass)
	for _, cidr := range c.Notifications.AllowCIDRs {
		_, err := netip.ParsePrefix(cidr)
		check(err == nil, "notifications.allow_cidrs %q: want a CIDR such as 10.20.0.0/16", cidr)
	}
	n := c.Notifications
	check(*n.DeliveredRetention == 0 || *n.DeliveredRetention >= time.Minute, "notifications.delivered_retention %v: want 0 or at least 1m", *n.DeliveredRetention)
	check(*n.AbandonedRetention >= time.Hour, "notifications.abandoned_retention %v: want at least 1h", *n.AbandonedRetention)
	names := map[string]bool{}
	for i, d := range c.Drivers {
		check(validDriverName.MatchString(d.Name) && !names[d.Name], "drivers[%d]: a name (%s) is required, once", i, validDriverName)
		check((d.Path == "") == (d.SHA256 == ""), "drivers[%d]: path and sha256 go together", i)
		check(d.Key == "" || validDriverName.MatchString(d.Key), "drivers[%d]: key must match %s", i, validDriverName)
		check(d.Key == "" || d.Path == "", "drivers[%d]: key is for an installed plugin, not one pinned by path", i)
		if d.SHA256 != "" {
			sum, err := hex.DecodeString(d.SHA256)
			check(err == nil && len(sum) == sha256.Size, "drivers[%d]: sha256 must be 64 hexadecimal digits", i)
		}
		names[d.Name] = true
	}
	_, _, err := net.SplitHostPort(c.API.Listen)
	check(err == nil, "api.listen %q: want host:port", c.API.Listen)
	check(c.API.TLS.CertFile != "" && c.API.TLS.KeyFile != "", "api.tls.cert_file and api.tls.key_file are required")
	check(c.API.MaxWatches > 0, "api.max_watches must be positive")
	if a := c.API.AdvertiseURL; a != "" {
		u, err := url.Parse(a)
		check(err == nil && u.Scheme == "https" && u.Host != "" && u.Hostname() != "" && (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.User == nil,
			"api.advertise_url %q: want https://host:port", a)
	}
	check(c.API.Forward.PeerCAFile == "" || c.API.AdvertiseURL != "", "api.forward.peer_ca_file needs api.advertise_url")
	check(c.API.Keys.DefaultLifetime > 0 && c.API.Keys.DefaultLifetime <= c.API.Keys.MaxLifetime,
		"api.keys: default_lifetime must be positive and at most max_lifetime")
	rl := c.API.RateLimit
	check(rl.TenantPerSecond > 0 && rl.PrincipalPerSecond > 0 && rl.Burst >= 1 && rl.FailuresPerMinute > 0, "api.rate_limit: the rates must be positive and the burst at least 1")
	issuers, names, clients := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, o := range c.API.OIDC {
		if o.CLIClientID != "" {
			clients[o.CLIClientID] = true
		}
	}
	for _, u := range c.UI.Issuers {
		clients[u.ClientID] = true
	}
	for i := range c.API.OIDC {
		o := &c.API.OIDC[i]
		if len(o.Scopes) == 0 {
			o.Scopes = []string{"openid", "offline_access"}
		}
		check(issuerName.MatchString(o.Name) && !names[o.Name], "api.oidc[%d].name %q: [a-z0-9-], up to 32, required and unique", i, o.Name)
		names[o.Name] = true
		// an ID token, whose aud is a client ID, is then never a bearer token (§5)
		check(!clients[o.Audience], "api.oidc[%d].audience %q is a client ID: it must differ from every cli_client_id", i, o.Audience)
		if su := o.StepUp; su != nil {
			check(len(su.ACRValues) > 0 && su.MaxAge > 0, "api.oidc[%d].step_up: acr_values and a positive max_age are required", i)
		}
		if o.GroupsClaim == "" {
			o.GroupsClaim = "groups"
		}
		if o.MaxTokenLifetime == 0 {
			o.MaxTokenLifetime = time.Hour
		}
		check(o.MaxTokenLifetime > 0 && o.MaxTokenLifetime <= 24*time.Hour, "api.oidc[%d].max_token_lifetime %v: want up to 24h", i, o.MaxTokenLifetime)
		check(strings.HasPrefix(o.Issuer, "https://") && !issuers[o.Issuer], "api.oidc[%d].issuer: an https URL is required, once", i)
		check(o.Audience != "", "api.oidc[%d].audience is required", i)
		issuers[o.Issuer] = true
	}
	for i := range c.API.LDAP {
		errs = append(errs, c.API.LDAP[i].validate(i, names)...)
	}
	errs = append(errs, c.validateUI(names)...)
	domains := map[string]bool{}
	for i, td := range c.API.SPIFFE.TrustDomains {
		check(td.Name != "" && !domains[td.Name], "api.spiffe.trust_domains[%d].name: required, once", i)
		check(td.X509BundleFile != "" || td.JWTBundleFile != "", "api.spiffe.trust_domains[%d]: x509_bundle_file or jwt_bundle_file is required", i)
		check(td.JWTBundleFile == "" || c.API.SPIFFE.Audience != "", "api.spiffe.audience is required with a jwt_bundle_file")
		domains[td.Name] = true
	}
	if c.Metrics.Listen != "off" {
		_, _, err := net.SplitHostPort(c.Metrics.Listen)
		check(err == nil, "metrics.listen %q: want host:port or off", c.Metrics.Listen)
	}
	return errors.Join(errs...)
}

// validate checks a directory and completes its defaults; names are the
// issuers' names so far, which it joins.
func (l *LDAP) validate(i int, names map[string]bool) []error {
	var errs []error
	check := func(ok bool, format string, args ...any) {
		if !ok {
			errs = append(errs, fmt.Errorf("api.ldap[%d]"+format, append([]any{i}, args...)...))
		}
	}
	check(issuerName.MatchString(l.Name) && !names[l.Name] && l.Name != "local", ".name %q: [a-z0-9-], up to 32, required, unique among api.oidc and api.ldap, not local", l.Name)
	names[l.Name] = true
	u, err := url.Parse(l.URL)
	ok := err == nil && u.Hostname() != "" && (u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.User == nil
	check(ok && (u.Scheme == "ldaps" && !l.StartTLS || u.Scheme == "ldap" && l.StartTLS),
		".url %q: want ldaps://host[:port], or ldap://host[:port] with start_tls (plain LDAP is refused)", l.URL)
	check(l.BindDN != "" && l.BindPasswordFile != "", ": bind_dn and bind_password_file are required")
	check(l.UserBase != "" && strings.Count(l.UserFilter, "{username}") > 0 && strings.HasPrefix(l.UserFilter, "("),
		": user_base and a user_filter with {username}, in parentheses, are required")
	if l.IDAttribute == "" {
		l.IDAttribute = "entryUUID"
	}
	if l.GroupFilter == "" {
		l.GroupFilter = "(member={dn})"
	}
	if l.GroupAttribute == "" {
		l.GroupAttribute = "cn"
	}
	check(strings.HasPrefix(l.GroupFilter, "(") && (strings.Contains(l.GroupFilter, "{dn}") || strings.Contains(l.GroupFilter, "{username}")),
		".group_filter %q: want a filter with {dn} or {username}", l.GroupFilter)
	if l.Timeout == 0 {
		l.Timeout = 5 * time.Second
	}
	check(l.Timeout > 0 && l.Timeout <= time.Minute, ".timeout %v: want up to 1m", l.Timeout)
	return errs
}

// validateUI checks the ui section; apiIssuers are the names of api.oidc.
func (c *Config) validateUI(apiIssuers map[string]bool) []error {
	u := c.UI
	if !u.Enabled {
		return nil
	}
	var errs []error
	check := func(ok bool, format string, args ...any) {
		if !ok {
			errs = append(errs, fmt.Errorf(format, args...))
		}
	}
	o, err := url.Parse(u.ExternalOrigin)
	check(err == nil && o.Scheme == "https" && o.Hostname() != "" && o.Path == "" && o.RawQuery == "" && o.User == nil && o.Fragment == "",
		"ui.external_origin %q: want https://host[:port]", u.ExternalOrigin)
	check(len(u.Issuers) > 0 || c.Mode == ModeDevelopment || len(c.API.LDAP) > 0, "ui.issuers: at least one is required, without api.ldap")
	seen := map[string]bool{}
	for i := range u.Issuers {
		is := &c.UI.Issuers[i]
		check(apiIssuers[is.Name] && !seen[is.Name], "ui.issuers[%d].name %q: the name of an api.oidc issuer, once", i, is.Name)
		seen[is.Name] = true
		check(is.ClientID != "" && is.ClientSecretFile != "", "ui.issuers[%d]: client_id and client_secret_file are required", i)
		if len(is.Scopes) == 0 {
			is.Scopes = []string{"openid", "offline_access"}
		}
	}
	check(u.Session.Idle >= time.Minute && u.Session.Idle <= u.Session.Absolute && u.Session.Absolute <= 7*24*time.Hour,
		"ui.session: want 1m <= idle <= absolute <= 168h")
	return errs
}

// validateMode checks what the mode allows (veho-deployment-modes.md §3):
// in development, a loopback listener unless allow_remote, and no OIDC or
// LDAP.
func (c *Config) validateMode() []error {
	switch c.Mode {
	case ModeFull, ModeSingle:
		if c.Development.AllowRemote {
			return []error{errors.New("development.allow_remote only applies to mode development")}
		}
		return nil
	case ModeDevelopment:
	default:
		return []error{fmt.Errorf("mode %q: want full, single or development", c.Mode)}
	}
	var errs []error
	if !c.Development.AllowRemote && !loopback(c.API.Listen) {
		errs = append(errs, fmt.Errorf("api.listen %q: mode development listens on a loopback address, unless development.allow_remote", c.API.Listen))
	}
	if len(c.API.OIDC) > 0 {
		errs = append(errs, errors.New("api.oidc: mode development signs people in with local users only"))
	}
	if len(c.API.LDAP) > 0 {
		errs = append(errs, errors.New("api.ldap: mode development signs people in with local users only"))
	}
	return errs
}

// loopback is true when addr's host is a loopback address or localhost.
func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
