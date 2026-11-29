// Package oci is the graph of an OCI image as veho copies it
// (.specs/veho-oci.md §3.2): a reference pinned to its root, walked over its
// indexes, manifests, blobs, referrers and cosign artifacts, into the items
// of a multi-object job, in phases, with the synthetic objects (a rebuilt
// index of chosen platforms, index.json, oci-layout) made inline. The oci
// driver walks a registry with it, the engine an OCI image layout.
package oci

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/dihedron/veho/pkg/plugin"
	"github.com/google/go-containerregistry/pkg/name"
)

// MaxManifest is the largest manifest read (the distribution spec's limit).
const MaxManifest = 4 << 20

// Limits of the walk (OCI-4).
const (
	maxDepth            = 3  // referrers of referrers of referrers
	maxReferrersPerNode = 64 // referrers of one manifest
)

// Reference is a repository and its tag or digest, as a source or a
// destination path names them.
type Reference struct {
	Repository string
	Tag        string // empty when pinned by digest only
	Digest     string // sha256:<hex>, empty when by tag
}

// dummy is the registry the repository grammar is parsed under: a path
// never names a registry, its endpoint does.
const dummy = "veho.invalid"

// ParseReference parses <repository>(:<tag>|@sha256:<hex>), or a bare
// repository when bare is true (a destination without a tag).
func ParseReference(path string, bare bool) (Reference, error) {
	repo := path
	if i := strings.IndexAny(path, ":@"); i >= 0 {
		repo = path[:i]
		// a tag or a digest, not both: the parser would drop the tag
		// (found by FuzzParseReference)
		if path[i] == ':' && strings.Contains(path[i:], "@") {
			return Reference{}, plugin.Wrapf(plugin.Permanent, "oci: reference %q: a tag or a digest, not both", path)
		}
	}
	// the distribution spec's components: go-containerregistry's parser
	// takes ".." (found by FuzzParseReference)
	for _, c := range strings.Split(repo, "/") {
		if !componentRE.MatchString(c) {
			return Reference{}, plugin.Wrapf(plugin.Permanent, "oci: reference %q: want <repository>:<tag> or <repository>@sha256:<hex>", path)
		}
	}
	full := dummy + "/" + path
	if r, err := name.NewDigest(full, name.StrictValidation); err == nil {
		if !strings.HasPrefix(r.DigestStr(), "sha256:") {
			return Reference{}, plugin.Wrapf(plugin.Permanent, "oci: reference %q: only sha256 digests", path)
		}
		return Reference{Repository: r.RepositoryStr(), Digest: r.DigestStr()}, nil
	}
	if r, err := name.NewTag(full, name.StrictValidation); err == nil && strings.Contains(path[strings.LastIndex(path, "/")+1:], ":") {
		return Reference{Repository: r.RepositoryStr(), Tag: r.TagStr()}, nil
	}
	if bare {
		if r, err := name.NewRepository(full, name.StrictValidation); err == nil {
			return Reference{Repository: r.RepositoryStr()}, nil
		}
	}
	return Reference{}, plugin.Wrapf(plugin.Permanent, "oci: reference %q: want <repository>:<tag> or <repository>@sha256:<hex>", path)
}

// String is the reference as a path.
func (r Reference) String() string {
	switch {
	case r.Digest != "":
		return r.Repository + "@" + r.Digest
	case r.Tag != "":
		return r.Repository + ":" + r.Tag
	}
	return r.Repository
}

// Options are what of an image is copied (veho-oci.md §3.1).
type Options struct {
	Platforms []string
	Referrers bool   // the referrers and cosign artifacts
	Tag       string // the tag index.json names, if any
	Max       int    // the most items (ErrTooMany beyond)
}

var componentRE = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)

var platformRE = regexp.MustCompile(`^[a-z0-9]+/[a-z0-9_]+(/[a-z0-9]+)?$`)

// OptionsOf checks the job's options and turns them into Options.
func OptionsOf(o plugin.ExpandOptions, tag string) (Options, error) {
	out := Options{Platforms: o.Platforms, Referrers: o.Referrers != "none", Tag: tag, Max: o.Max}
	if o.Referrers != "" && o.Referrers != "all" && o.Referrers != "none" {
		return Options{}, plugin.Wrapf(plugin.Permanent, "oci: referrers %q: want all or none", o.Referrers)
	}
	for _, p := range o.Platforms {
		if !platformRE.MatchString(p) {
			return Options{}, plugin.Wrapf(plugin.Permanent, "oci: platform %q: want os/arch[/variant]", p)
		}
	}
	return out, nil
}

// Key is the layout key of a digest: blobs/sha256/<hex>.
func Key(digest string) string { return "blobs/" + strings.Replace(digest, ":", "/", 1) }

// DigestOfKey is the digest a layout key names, or "" when it names none.
func DigestOfKey(key string) string {
	hex, ok := strings.CutPrefix(key, "blobs/sha256/")
	if !ok || !isHex64(hex) {
		return ""
	}
	return "sha256:" + hex
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// The keys of the layout's own files.
const (
	KeyIndex  = "index.json"
	KeyLayout = "oci-layout"
	// MediaLayout is the media type veho gives oci-layout (it has none).
	MediaLayout = "application/vnd.oci.layout.header.v1+json"
)

func errf(format string, a ...any) error {
	return plugin.Wrapf(plugin.Permanent, "oci: %s", fmt.Sprintf(format, a...))
}
