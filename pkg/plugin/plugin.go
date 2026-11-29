// Package plugin is the contract between veho's core and its storage drivers
// (.specs/veho-plugins.md): the types every driver implements, the error
// classes and the in-process registry. A driver manages one kind of storage
// and acts on one endpoint at a time; it knows nothing of policies, topology
// or jobs (PLG-11).
package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Driver is the factory of one kind of storage, registered once.
type Driver interface {
	// Name is the endpoints' driver field: "file", "s3".
	Name() string
	// Schemes are the URL schemes ParseRef understands.
	Schemes() []string
	Capabilities() Capabilities
	// ConfigSchema is the JSON Schema of an endpoint's configuration (PLG-10).
	ConfigSchema() []byte
	// ParseRef turns a URL of one of Schemes into a reference.
	ParseRef(url string) (Ref, error)
	// Open binds a client to an endpoint's configuration and credentials. It
	// is called per transfer attempt: cheap and safe for concurrent use.
	Open(ctx context.Context, cfg Config, creds Credentials) (Client, error)
}

// ConfigChecker is a driver that checks an endpoint's configuration when the
// endpoint is created, so that a configuration it would refuse at every
// transfer is refused at once (part of PLG-10, backlog 39). Built-in
// drivers only: the plugin protocol does not carry it yet.
type ConfigChecker interface {
	CheckConfig(ctx context.Context, cfg Config) error
}

// Keyer is a driver whose keys depend on the endpoint's configuration (a
// Nexus repository's format, veho-multi-object.md §2.2): KeysOf gives the
// Capabilities.Keys of an endpoint configured with cfg. A driver without it
// has Capabilities().Keys for every endpoint.
type Keyer interface {
	KeysOf(ctx context.Context, cfg Config) (string, error)
}

// Presigner is a source that can give a URL to read an object without
// credentials, for a time: an S3 presigned GET, an HTTP URL that needs none.
// It is for a destination that pulls (Puller); the URL is a credential for
// its lifetime, so it goes only to that destination, never to a log
// (veho-openstack.md §3.2). An endpoint that cannot is a Permanent error.
type Presigner interface {
	PresignRead(ctx context.Context, ref Ref, version string, ttl time.Duration) (string, error)
}

// Flow is a network connection a client of an endpoint makes, from an
// executor to Host:Port, for the endpoint's network checks
// (veho-network-checks.md §3). A flow veho cannot probe (FTP's passive
// data ports, chosen by the server) says why in Unprobed, Port 0.
type Flow struct {
	Purpose    string `json:"purpose"` // what it is for: "s3", "keystone", "glance", "ftp data", ...
	Host       string `json:"host"`
	Port       int    `json:"port,omitempty"`
	TLS        bool   `json:"tls,omitempty"`
	ServerName string `json:"server_name,omitempty"` // the name the certificate must carry; default Host
	Handshake  string `json:"handshake,omitempty"`   // "": TCP, or TLS with TLS; "ssh"
	CACert     string `json:"ca_cert,omitempty"`     // PEM certificates trusted besides the system's, for TLS
	Unprobed   string `json:"unprobed,omitempty"`
}

// URLFlow is the flow to a URL's host and port: TLS for https, verified
// for the URL's host with ca besides the system's roots.
func URLFlow(purpose, raw, ca string) (Flow, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" {
		return Flow{}, Wrapf(Permanent, "%s: %q is not an http or https URL", purpose, raw)
	}
	f := Flow{Purpose: purpose, Host: u.Hostname(), Port: 80}
	if u.Scheme == "https" {
		f.Port, f.TLS, f.ServerName, f.CACert = 443, true, u.Hostname(), ca
	}
	if p := u.Port(); p != "" {
		if f.Port, err = strconv.Atoi(p); err != nil || f.Port < 1 || f.Port > 65535 {
			return Flow{}, Wrapf(Permanent, "%s: port %q", purpose, p)
		}
	}
	return f, nil
}

// MaxFlows bounds the flows of one endpoint (NC-3).
const MaxFlows = 64

// FlowLister is a client that says which flows it makes; a client without
// it makes none that veho checks (a local file system).
type FlowLister interface {
	Flows(ctx context.Context) ([]Flow, error)
}

// Puller is an upload whose destination fetches the object itself from a
// URL (Glance's web-download): the engine gives it the source's presigned
// URL in place of the parts, then reads the object back to check it.
type Puller interface {
	// PullTTL is the lifetime the URL needs; zero: this upload takes parts.
	PullTTL() time.Duration
	// Pull makes the destination fetch url and waits for it; the object is
	// still invisible, and the returned reference reads it back before
	// Commit.
	Pull(ctx context.Context, url string) (Ref, error)
}

// Capabilities are what a driver can do; the core adapts to them (PLG-9).
type Capabilities struct {
	Source          bool
	Sink            bool
	RangeRead       bool // required for Source
	ResumableUpload bool // Resume works in another process, from Upload.Token
	// ResumableFrom is the smallest object whose upload is resumable; a
	// smaller one is copied in one step, as without ResumableUpload (an OCI
	// manifest, held in memory until Commit). Zero: every object.
	ResumableFrom  int64
	ParallelParts  bool // parts may be written out of order and concurrently
	NativeChecksum []string
	MaxParts       int
	MinPartSize    int64 // every part but the last
	MaxPartSize    int64
	ServerSideCopy bool
	// Keys is what the driver's keys are (veho-multi-object.md §2.2):
	// KeysPaths, KeysSingle (also the empty value) or KeysOCI.
	Keys string
}

// The kinds of keys of Capabilities.Keys.
const (
	// KeysPaths: keys are '/'-separated paths; any number of objects under
	// a path, as a source and as a destination.
	KeysPaths = "paths"
	// KeysSingle: one object per path, no hierarchy; never the destination
	// of a set of objects.
	KeysSingle = "single"
	// KeysOCI: an OCI registry; as a destination, only OCI items.
	KeysOCI = "oci"
)

// Expander is optional on a source's Client: it resolves a reference into
// the objects to copy (veho-multi-object.md §2.1). A reference that names one
// object gives ErrSingle; more than opts.Max objects give ErrTooMany.
type Expander interface {
	Expand(ctx context.Context, ref Ref, opts ExpandOptions) (Expansion, error)
}

// ExpandOptions are a job's source options (veho-oci.md §6.1): Max for every
// driver, the others for a driver of KeysOCI only.
type ExpandOptions struct {
	Max int `json:"max"`
	// Platforms are the os/arch[/variant] kept from an index; empty, all.
	Platforms []string `json:"platforms,omitempty"`
	// Referrers is all (the default, "") or none.
	Referrers string `json:"referrers,omitempty"`
	// RefName picks a layout's manifest by its ref.name annotation.
	RefName string `json:"ref_name,omitempty"`
}

// PathsOnly refuses the options only an OCI source takes, so that a client
// never believes they were applied.
func (o ExpandOptions) PathsOnly() error {
	if len(o.Platforms) > 0 || o.Referrers != "" || o.RefName != "" {
		return Wrapf(Permanent, "the options platforms, referrers and ref_name are for OCI sources only")
	}
	return nil
}

// Expansion is what a reference expands into: every later read of an item
// is of Ref{Key: Join(Pinned, item.Key)}.
type Expansion struct {
	Pinned string `json:"pinned"`
	Items  []Item `json:"items"`
}

// Item is one object of an expansion.
type Item struct {
	Key         string `json:"key"` // relative to the base, '/'-separated, clean (ValidKey)
	Size        int64  `json:"size"`
	Version     string `json:"version,omitempty"` // what Stat returns for it (SRC-1)
	Phase       int    `json:"phase,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	SHA256      string `json:"sha256,omitempty"` // hex, when the source knows the content's digest
	// Data is an object the expansion made itself (an OCI index.json, a
	// rebuilt index), at most MaxInline bytes: recorded with the job and
	// read from there, never from the source (veho-oci.md §12).
	Data []byte `json:"data,omitempty"`
}

// MaxInline is the most bytes of an Item's Data.
const MaxInline = 1 << 20

// Join names key under base: base with one '/' then key; an empty key is
// base itself (a single object).
func Join(base, key string) string {
	if key == "" {
		return base
	}
	if base == "" {
		return key
	}
	return strings.TrimSuffix(base, "/") + "/" + key
}

// MaxKey is the longest key of an item, in bytes.
const MaxKey = 1024

// ValidKey checks an item's key (MO-1): relative, '/'-separated, no empty,
// '.' or '..' segment, no backslash or control character, at most MaxKey
// bytes, valid UTF-8.
func ValidKey(key string) error {
	switch {
	case key == "":
		return errors.New("an empty key")
	case len(key) > MaxKey:
		return fmt.Errorf("a key of %d bytes, more than %d", len(key), MaxKey)
	case !utf8.ValidString(key):
		return errors.New("a key that is not UTF-8")
	}
	for _, r := range key {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return fmt.Errorf("the key %q has a control character or a backslash", key)
		}
	}
	for seg := range strings.SplitSeq(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("the key %q has an empty, '.' or '..' segment", key)
		}
	}
	return nil
}

// Ref names an object: Container is the bucket (empty: the endpoint's
// default), Key the object's name inside it.
type Ref struct {
	Container string `json:"container,omitempty"`
	Key       string `json:"key"`
}

// Config is an endpoint's configuration, as stored in endpoints.config.
type Config = json.RawMessage

// Credentials are an endpoint's secrets, passed per Open and never persisted
// or logged by a driver (PLG-5).
type Credentials map[string]string

// Client is a driver bound to one endpoint.
type Client interface {
	Source
	Sink
	Close() error
}

// Source reads objects.
type Source interface {
	Stat(ctx context.Context, ref Ref) (ObjectInfo, error)
	// ReadRange returns [off, off+length). With a non-empty ifVersion it
	// fails with class SourceChanged when the object's version differs.
	ReadRange(ctx context.Context, ref Ref, off, length int64, ifVersion string) (io.ReadCloser, error)
}

// Sink writes objects, through uploads invisible under the final name until
// they are committed (PLG-8).
type Sink interface {
	// Begin starts an upload of ref.
	Begin(ctx context.Context, ref Ref, info ObjectInfo, opts PutOptions) (Upload, error)
	// Resume re-attaches to an upload from its Token; class ResumeInvalid when
	// the upload is gone.
	Resume(ctx context.Context, ref Ref, token []byte) (Upload, error)
	Delete(ctx context.Context, ref Ref) error
}

// Upload is an upload in progress.
type Upload interface {
	// Token is opaque and serialisable; the core persists it.
	Token() []byte
	// WritePart writes part partNo (from 0) of length bytes; writing the same
	// part again with the same bytes is harmless.
	WritePart(ctx context.Context, partNo int, r io.Reader, length int64) (PartResult, error)
	// ListParts returns the parts written so far, by part number.
	ListParts(ctx context.Context) ([]PartResult, error)
	// Commit publishes the object atomically; committing again with the same
	// parts returns the object (PLG-7).
	Commit(ctx context.Context, parts []PartResult) (ObjectInfo, error)
	// Abort discards the upload; aborting one that is gone is no error.
	Abort(ctx context.Context) error
}

// ObjectInfo describes an object.
type ObjectInfo struct {
	Size      int64             `json:"size"`
	Version   string            `json:"version,omitempty"`
	Checksums map[string]string `json:"checksums,omitempty"` // algorithm to hex
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// PutOptions are the settings of an upload.
type PutOptions struct {
	ContentType string            `json:"content_type,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	// PartSize is the size of every part but the last, for a driver that
	// writes parts at offsets it computes (an OCI upload session).
	PartSize int64 `json:"part_size,omitempty"`
	// Overwrite is the job's policy (fail, skip, replace), for a driver
	// that meets an existing name only at Commit (an OCI tag).
	Overwrite string `json:"overwrite,omitempty"`
}

// PartResult is a written part.
type PartResult struct {
	PartNo int    `json:"part_no"`
	Size   int64  `json:"size"`
	ETag   string `json:"etag,omitempty"`
	SHA256 string `json:"sha256,omitempty"` // hex, of the bytes written; empty when unknown (ListParts)
}

// DecodeSettings decodes a driver's settings, a JSON object, into v,
// refusing keys v does not have, so that a misspelled setting is not dropped
// (veho-plugin-distribution.md §4). Empty settings are {}.
func DecodeSettings(settings json.RawMessage, v any) error {
	if len(bytes.TrimSpace(settings)) == 0 {
		settings = json.RawMessage("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(settings))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	return nil
}
