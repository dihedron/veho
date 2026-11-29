package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

	"github.com/dihedron/veho/pkg/oci"
	"github.com/dihedron/veho/pkg/plugin"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

// cosignTag is the ref.name of a cosign tag-scheme artifact.
var cosignTag = regexp.MustCompile(`^sha256-[0-9a-f]{64}\.(sig|att|sbom)$`)

// expandLayout is the expansion of an OCI image layout under path on any
// source (veho-oci.md §4.3): the graph of its root, read through the
// source's ReadRange, each object's version the source's own.
func expandLayout(ctx context.Context, src plugin.Client, path string, opts plugin.ExpandOptions) (string, []object, error) {
	f := &layoutFetcher{src: src, base: path, manifests: map[string][]byte{}}
	idx, err := f.index(ctx)
	if err != nil {
		return "", nil, err
	}
	root, tag, err := f.root(ctx, idx, opts.RefName)
	if err != nil {
		return "", nil, err
	}
	o, err := oci.OptionsOf(plugin.ExpandOptions{Max: opts.Max, Platforms: opts.Platforms, Referrers: opts.Referrers}, tag)
	if err != nil {
		return "", nil, err
	}
	items, err := oci.Expand(ctx, f, root, o)
	if errors.Is(err, plugin.ErrTooMany) {
		return "", nil, quotaExceeded("max_objects_per_job", "the layout %q has more than %d objects", path, opts.Max)
	}
	if err != nil {
		return "", nil, err
	}
	objects := make([]object, len(items))
	inline := 0
	for i, it := range items {
		if err := checkInline(it, &inline); err != nil {
			return "", nil, err
		}
		if it.Data == nil {
			info, err := src.Stat(ctx, plugin.Ref{Key: plugin.Join(path, it.Key)})
			if err != nil {
				return "", nil, drv(fmt.Errorf("engine: the layout's %s: %w", it.Key, err))
			}
			if info.Size != it.Size {
				return "", nil, plugin.Wrapf(plugin.Permanent, "engine: the layout's %s is %d bytes, its descriptor says %d", it.Key, info.Size, it.Size)
			}
			it.Version = info.Version
		}
		objects[i] = object{Key: it.Key, Phase: it.Phase, Size: it.Size, Version: it.Version, ContentType: it.ContentType, SHA256: it.SHA256, Data: it.Data}
	}
	return path, objects, nil
}

// layoutFetcher reads an OCI image layout for pkg/oci.
type layoutFetcher struct {
	src       plugin.Client
	base      string
	idx       *v1.IndexManifest
	manifests map[string][]byte
}

// read is a whole object of the layout, at most limit bytes.
func (f *layoutFetcher) read(ctx context.Context, key string, limit int64) ([]byte, error) {
	ref := plugin.Ref{Key: plugin.Join(f.base, key)}
	info, err := f.src.Stat(ctx, ref)
	if err != nil {
		if errors.Is(err, plugin.ErrNotFound) {
			return nil, plugin.Wrapf(plugin.Permanent, "engine: the layout %q has no %s", f.base, key)
		}
		return nil, drv(err)
	}
	if info.Size > limit {
		return nil, plugin.Wrapf(plugin.Permanent, "engine: the layout's %s is %d bytes, more than %d", key, info.Size, limit)
	}
	r, err := f.src.ReadRange(ctx, ref, 0, info.Size, info.Version)
	if err != nil {
		return nil, drv(err)
	}
	defer func() { _ = r.Close() }()
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, drv(err)
	}
	return b, nil
}

func (f *layoutFetcher) index(ctx context.Context) (*v1.IndexManifest, error) {
	if f.idx != nil {
		return f.idx, nil
	}
	b, err := f.read(ctx, oci.KeyIndex, oci.MaxManifest)
	if err != nil {
		return nil, err
	}
	idx, err := v1.ParseIndexManifest(bytes.NewReader(b))
	if err != nil {
		return nil, plugin.Wrapf(plugin.Permanent, "engine: the layout's index.json: %v", err)
	}
	f.idx = idx
	return idx, nil
}

// root is the layout's image: the entry named refName, or the one entry
// that is neither a referrer nor a cosign artifact; and its tag.
func (f *layoutFetcher) root(ctx context.Context, idx *v1.IndexManifest, refName string) (v1.Descriptor, string, error) {
	var found []v1.Descriptor
	for _, m := range idx.Manifests {
		name := m.Annotations["org.opencontainers.image.ref.name"]
		switch {
		case refName != "":
			if name == refName {
				found = append(found, m)
			}
		case cosignTag.MatchString(name):
		default:
			subject, err := f.subject(ctx, m)
			if err != nil {
				return v1.Descriptor{}, "", err
			}
			if subject == "" {
				found = append(found, m)
			}
		}
	}
	if len(found) != 1 {
		return v1.Descriptor{}, "", plugin.Wrapf(plugin.Permanent, "engine: the layout %q has %d images%s: name one with ref_name", f.base, len(found),
			map[bool]string{true: " named " + refName, false: ""}[refName != ""])
	}
	return found[0], found[0].Annotations["org.opencontainers.image.ref.name"], nil
}

// subject is the digest a manifest or index refers to, or "".
func (f *layoutFetcher) subject(ctx context.Context, m v1.Descriptor) (string, error) {
	b, err := f.Manifest(ctx, m.Digest.String())
	if err != nil {
		return "", err
	}
	var doc struct {
		Subject *v1.Descriptor `json:"subject"`
	}
	if json.Unmarshal(b, &doc) != nil || doc.Subject == nil {
		return "", nil
	}
	return doc.Subject.Digest.String(), nil
}

func (f *layoutFetcher) Manifest(ctx context.Context, digest string) ([]byte, error) {
	if b, ok := f.manifests[digest]; ok {
		return b, nil
	}
	b, err := f.read(ctx, oci.Key(digest), oci.MaxManifest)
	if err != nil {
		return nil, err
	}
	f.manifests[digest] = b
	return b, nil
}

// Referrers are the entries of index.json whose subject is digest: a
// layout has no Referrers API (veho-oci.md §12, 2).
func (f *layoutFetcher) Referrers(ctx context.Context, digest string) ([]v1.Descriptor, error) {
	var out []v1.Descriptor
	for _, m := range f.idx.Manifests {
		s, err := f.subject(ctx, m)
		if err != nil {
			return nil, err
		}
		if s == digest {
			r := m
			r.Annotations = nil
			out = append(out, r)
		}
	}
	return out, nil
}

// Tag is the entry of index.json named tag.
func (f *layoutFetcher) Tag(_ context.Context, tag string) (*v1.Descriptor, error) {
	for _, m := range f.idx.Manifests {
		if m.Annotations["org.opencontainers.image.ref.name"] == tag {
			d := m
			d.Annotations = nil
			return &d, nil
		}
	}
	return nil, nil
}
