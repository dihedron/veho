package oci

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/dihedron/veho/pkg/plugin"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// Fetcher reads a graph: a registry, or an OCI image layout.
type Fetcher interface {
	// Manifest returns the manifest of digest, at most MaxManifest bytes;
	// Expand checks them against the digest.
	Manifest(ctx context.Context, digest string) ([]byte, error)
	// Referrers returns the descriptors of the manifests whose subject is
	// digest.
	Referrers(ctx context.Context, digest string) ([]v1.Descriptor, error)
	// Tag returns the descriptor a tag points to, nil when there is none.
	Tag(ctx context.Context, tag string) (*v1.Descriptor, error)
}

// cosignSuffixes are cosign's tag-scheme artifacts of a digest (decision 6).
var cosignSuffixes = []string{".sig", ".att", ".sbom"}

// node is an object of the graph.
type node struct {
	desc  v1.Descriptor
	data  []byte   // inline: a rebuilt index
	after []string // the digests it must follow
	phase int      // -1 while computed (a cycle), -2 before
}

type walk struct {
	f       Fetcher
	o       Options
	nodes   map[string]*node
	order   []string        // the digests in the order they were found
	refs    []v1.Descriptor // the referrers found, for index.json
	cosign  []v1.Descriptor // the cosign artifacts, ref.name annotated
	visited map[string]bool // manifests whose referrers were asked
}

// Expand walks the image whose root is described by root and returns its
// items (veho-oci.md §3.2): one per distinct digest keyed blobs/sha256/<hex>,
// then oci-layout and index.json, in phases. With o.Platforms and an index
// at the root, the root is rebuilt with those platforms only.
func Expand(ctx context.Context, f Fetcher, root v1.Descriptor, o Options) ([]plugin.Item, error) {
	w := &walk{f: f, o: o, nodes: map[string]*node{}, visited: map[string]bool{}}
	rootDigest, err := w.visit(ctx, root, nil, 0, true)
	if err != nil {
		return nil, err
	}
	items := make([]plugin.Item, 0, len(w.order)+2)
	items = append(items, inline(KeyLayout, MediaLayout, []byte(`{"imageLayoutVersion":"1.0.0"}`), 0))
	last := 0
	for _, d := range w.order {
		p, err := w.phase(d)
		if err != nil {
			return nil, err
		}
		last = max(last, p)
		n := w.nodes[d]
		hex := strings.TrimPrefix(d, "sha256:")
		it := plugin.Item{Key: Key(d), Size: n.desc.Size, Version: d, Phase: p, ContentType: string(n.desc.MediaType), SHA256: hex}
		if n.data != nil {
			it.Data = n.data
		}
		items = append(items, it)
	}
	index, err := w.indexJSON(rootDigest)
	if err != nil {
		return nil, err
	}
	items = append(items, inline(KeyIndex, string(types.OCIImageIndex), index, last+1))
	if o.Max > 0 && len(items) > o.Max {
		return nil, plugin.ErrTooMany
	}
	return items, nil
}

func inline(key, media string, data []byte, phase int) plugin.Item {
	sum := sha256.Sum256(data)
	return plugin.Item{Key: key, Size: int64(len(data)), Version: "sha256:" + hex.EncodeToString(sum[:]), Phase: phase,
		ContentType: media, SHA256: hex.EncodeToString(sum[:]), Data: data}
}

func isManifest(mt types.MediaType) bool {
	switch mt {
	case types.OCIImageIndex, types.OCIManifestSchema1, types.DockerManifestList, types.DockerManifestSchema2:
		return true
	}
	return false
}

func isIndex(mt types.MediaType) bool {
	return mt == types.OCIImageIndex || mt == types.DockerManifestList
}

// nonDistributable are layers referenced, never copied (§3.2, 6).
func nonDistributable(d v1.Descriptor) bool {
	switch d.MediaType {
	case types.DockerForeignLayer, types.OCIRestrictedLayer, types.OCIUncompressedRestrictedLayer:
		return true
	}
	return len(d.URLs) > 0
}

// visit adds desc and what it names; after are the digests it must follow
// (its subject's, for a referrer). It returns the digest it was added as
// (another one for a rebuilt root).
func (w *walk) visit(ctx context.Context, desc v1.Descriptor, after []string, depth int, root bool) (string, error) {
	d := desc.Digest.String()
	if desc.Digest.Algorithm != "sha256" || !isHex64(desc.Digest.Hex) {
		return "", errf("descriptor %q: only sha256 digests", d)
	}
	if n, ok := w.nodes[d]; ok {
		n.after = append(n.after, after...)
		return d, nil
	}
	switch desc.MediaType {
	case types.DockerManifestSchema1, types.DockerManifestSchema1Signed:
		return "", errf("%s is a schema 1 manifest: not copied", d)
	}
	if desc.Size < 0 {
		return "", errf("descriptor %q: a negative size", d)
	}
	if !isManifest(desc.MediaType) {
		return d, w.add(d, &node{desc: desc, after: after})
	}
	if desc.Size > MaxManifest {
		return "", errf("manifest %s: %d bytes, more than %d", d, desc.Size, MaxManifest)
	}
	raw, err := w.f.Manifest(ctx, d)
	if err != nil {
		return "", err
	}
	if sum := sha256.Sum256(raw); int64(len(raw)) != desc.Size || "sha256:"+hex.EncodeToString(sum[:]) != d {
		return "", errf("manifest %s: the bytes are not its digest or size", d)
	}
	n := &node{desc: desc, after: after}
	if isIndex(desc.MediaType) {
		idx, err := v1.ParseIndexManifest(bytes.NewReader(raw))
		if err != nil {
			return "", errf("index %s: %v", d, err)
		}
		children := idx.Manifests
		if root && len(w.o.Platforms) > 0 {
			if children, err = w.platforms(d, children); err != nil {
				return "", err
			}
			if raw, err = rebuild(raw, children); err != nil {
				return "", err
			}
			sum := sha256.Sum256(raw)
			nd, _ := v1.NewHash("sha256:" + hex.EncodeToString(sum[:]))
			n.desc.Digest, n.desc.Size, n.data = nd, int64(len(raw)), raw
			d = nd.String()
		}
		if err := w.add(d, n); err != nil {
			return "", err
		}
		for _, c := range children {
			cd, err := w.visit(ctx, c, nil, depth, false)
			if err != nil {
				return "", err
			}
			n.after = append(n.after, cd)
		}
	} else {
		m, err := v1.ParseManifest(bytes.NewReader(raw))
		if err != nil {
			return "", errf("manifest %s: %v", d, err)
		}
		if err := w.add(d, n); err != nil {
			return "", err
		}
		for _, c := range append([]v1.Descriptor{m.Config}, m.Layers...) {
			if nonDistributable(c) || c.Digest.Hex == "" {
				continue
			}
			cd, err := w.visit(ctx, c, nil, depth, false)
			if err != nil {
				return "", err
			}
			n.after = append(n.after, cd)
		}
	}
	// the referrers of the image as the source has it: a rebuilt index has
	// none (its signatures sign another digest)
	if w.o.Referrers && n.data == nil {
		if err := w.referrers(ctx, d, depth); err != nil {
			return "", err
		}
	}
	return d, nil
}

// add records a node; past Options.Max items (with oci-layout and
// index.json) the walk stops at once (MO-2).
func (w *walk) add(d string, n *node) error {
	n.phase = -2
	w.nodes[d] = n
	w.order = append(w.order, d)
	if w.o.Max > 0 && len(w.order)+2 > w.o.Max {
		return plugin.ErrTooMany
	}
	return nil
}

// referrers adds the referrers and cosign artifacts of the manifest d.
func (w *walk) referrers(ctx context.Context, d string, depth int) error {
	if depth >= maxDepth || w.visited[d] {
		return nil
	}
	w.visited[d] = true
	refs, err := w.f.Referrers(ctx, d)
	if err != nil {
		return err
	}
	if len(refs) > maxReferrersPerNode {
		return errf("manifest %s has %d referrers, more than %d", d, len(refs), maxReferrersPerNode)
	}
	for _, r := range refs {
		if _, seen := w.nodes[r.Digest.String()]; !seen {
			w.refs = append(w.refs, r)
		}
		if _, err := w.visit(ctx, r, []string{d}, depth+1, false); err != nil {
			return err
		}
	}
	for _, s := range cosignSuffixes {
		tag := strings.Replace(d, ":", "-", 1) + s
		desc, err := w.f.Tag(ctx, tag)
		if err != nil {
			return err
		}
		if desc == nil {
			continue
		}
		a := *desc
		a.Annotations = map[string]string{"org.opencontainers.image.ref.name": tag}
		w.cosign = append(w.cosign, a)
		if _, err := w.visit(ctx, *desc, []string{d}, depth+1, false); err != nil {
			return err
		}
	}
	return nil
}

// platforms keeps the index's manifests of the chosen platforms.
func (w *walk) platforms(d string, ms []v1.Descriptor) ([]v1.Descriptor, error) {
	var out []v1.Descriptor
	for _, m := range ms {
		if m.Platform == nil {
			continue
		}
		for _, p := range w.o.Platforms {
			parts := strings.Split(p, "/")
			if m.Platform.OS == parts[0] && m.Platform.Architecture == parts[1] && (len(parts) < 3 || m.Platform.Variant == parts[2]) {
				out = append(out, m)
				break
			}
		}
	}
	if len(out) == 0 {
		return nil, errf("index %s has none of the platforms %v", d, w.o.Platforms)
	}
	return out, nil
}

// rebuild is the index raw with only the manifests kept, in the source's
// order, every other field as it was: deterministic bytes (encoding/json
// sorts the keys), so the same digest at every expansion.
func rebuild(raw []byte, kept []v1.Descriptor) ([]byte, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errf("index: %v", err)
	}
	var all []json.RawMessage
	if err := json.Unmarshal(doc["manifests"], &all); err != nil {
		return nil, errf("index: %v", err)
	}
	digests := map[string]bool{}
	for _, k := range kept {
		digests[k.Digest.String()] = true
	}
	ms := []json.RawMessage{}
	for _, m := range all {
		var d struct{ Digest string }
		if json.Unmarshal(m, &d) == nil && digests[d.Digest] {
			ms = append(ms, m)
		}
	}
	b, err := json.Marshal(ms)
	if err != nil {
		return nil, err
	}
	doc["manifests"] = b
	return json.Marshal(doc)
}

// phase is 0 for a node that follows nothing, else one more than the
// highest of those it follows.
func (w *walk) phase(d string) (int, error) {
	n, ok := w.nodes[d]
	if !ok {
		return 0, errf("%s is named but not in the graph", d)
	}
	switch n.phase {
	case -1:
		return 0, errf("a cycle through %s", d)
	case -2:
	default:
		return n.phase, nil
	}
	n.phase = -1
	p := 0
	for _, a := range n.after {
		ap, err := w.phase(a)
		if err != nil {
			return 0, err
		}
		p = max(p, ap+1)
	}
	n.phase = p
	return p, nil
}

// indexJSON is the layout's index.json: the root, named by the tag, the
// referrers, and the cosign artifacts, named by their tags (§12, 2).
func (w *walk) indexJSON(root string) ([]byte, error) {
	r := w.nodes[root].desc
	r.Platform, r.URLs = nil, nil
	if w.o.Tag != "" {
		r.Annotations = map[string]string{"org.opencontainers.image.ref.name": w.o.Tag}
	}
	ms := append([]v1.Descriptor{r}, w.refs...)
	ms = append(ms, w.cosign...)
	ms = slices.Clip(ms)
	return json.Marshal(v1.IndexManifest{SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: ms})
}
