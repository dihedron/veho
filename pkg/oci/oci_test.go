package oci

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/dihedron/veho/pkg/plugin"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// OCI-T1: the references a path may give, and those refused.
func TestParseReference(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	for path, want := range map[string]Reference{
		"library/nginx:1.27": {Repository: "library/nginx", Tag: "1.27"},
		"app:latest":         {Repository: "app", Tag: "latest"},
		"team/app@" + d:      {Repository: "team/app", Digest: d},
		"a/b/c:v-1.2_3":      {Repository: "a/b/c", Tag: "v-1.2_3"},
	} {
		got, err := ParseReference(path, false)
		if err != nil || got != want || got.String() != path {
			t.Errorf("%q: %+v, %v", path, got, err)
		}
	}
	if got, err := ParseReference("team/app", true); err != nil || got != (Reference{Repository: "team/app"}) {
		t.Errorf("a bare repository: %+v, %v", got, err)
	}
	for _, path := range []string{"", "team/app", "/app:1", "a//b:1", "App:1", "app:", "app@sha512:" + strings.Repeat("a", 128),
		"app@sha256:abc", "app:" + strings.Repeat("t", 129), "../x:1", "a b:1"} {
		if r, err := ParseReference(path, false); err == nil {
			t.Errorf("%q accepted: %+v", path, r)
		}
	}
}

func TestOptionsOf(t *testing.T) {
	if o, err := OptionsOf(plugin.ExpandOptions{Max: 9, Platforms: []string{"linux/amd64", "linux/arm/v7"}}, "1.27"); err != nil ||
		!o.Referrers || o.Max != 9 || o.Tag != "1.27" {
		t.Errorf("%+v, %v", o, err)
	}
	if o, _ := OptionsOf(plugin.ExpandOptions{Referrers: "none"}, ""); o.Referrers {
		t.Error("referrers none")
	}
	for _, bad := range []plugin.ExpandOptions{{Referrers: "some"}, {Platforms: []string{"linux"}}, {Platforms: []string{"Linux/AMD64"}}} {
		if _, err := OptionsOf(bad, ""); plugin.ClassOf(err) != plugin.Permanent {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

func TestKeys(t *testing.T) {
	d := "sha256:" + strings.Repeat("0", 64)
	if k := Key(d); k != "blobs/sha256/"+strings.Repeat("0", 64) || DigestOfKey(k) != d {
		t.Errorf("%q", k)
	}
	for _, k := range []string{"index.json", "blobs/sha256/../x", "blobs/sha256/" + strings.Repeat("0", 63)} {
		if DigestOfKey(k) != "" {
			t.Errorf("%q names a digest", k)
		}
	}
}

// fake is a registry in memory.
type fake struct {
	manifests map[string][]byte
	referrers map[string][]v1.Descriptor
	tags      map[string]v1.Descriptor
}

func newFake() *fake {
	return &fake{manifests: map[string][]byte{}, referrers: map[string][]v1.Descriptor{}, tags: map[string]v1.Descriptor{}}
}

func (f *fake) Manifest(_ context.Context, d string) ([]byte, error) {
	b, ok := f.manifests[d]
	if !ok {
		return nil, plugin.ErrNotFound
	}
	return b, nil
}

func (f *fake) Referrers(_ context.Context, d string) ([]v1.Descriptor, error) {
	return f.referrers[d], nil
}

func (f *fake) Tag(_ context.Context, tag string) (*v1.Descriptor, error) {
	if d, ok := f.tags[tag]; ok {
		return &d, nil
	}
	return nil, nil
}

func descOf(mt types.MediaType, b []byte) v1.Descriptor {
	sum := sha256.Sum256(b)
	h, _ := v1.NewHash("sha256:" + hex.EncodeToString(sum[:]))
	return v1.Descriptor{MediaType: mt, Size: int64(len(b)), Digest: h}
}

func blob(n int) v1.Descriptor {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return descOf(types.OCILayer, b)
}

// put stores a manifest and returns its descriptor.
func (f *fake) put(mt types.MediaType, v any) v1.Descriptor {
	b, _ := json.Marshal(v)
	d := descOf(mt, b)
	f.manifests[d.Digest.String()] = b
	return d
}

func (f *fake) image(layers ...v1.Descriptor) v1.Descriptor {
	cfg := descOf(types.OCIConfigJSON, []byte(`{"architecture":"x"}`+rand.Text()))
	return f.put(types.OCIManifestSchema1, v1.Manifest{SchemaVersion: 2, MediaType: types.OCIManifestSchema1, Config: cfg, Layers: layers})
}

// image is a two-platform index sharing a layer, a referrer of the amd64
// manifest and a cosign signature of the index.
type fixture struct {
	f                        *fake
	root, amd, arm, ref, sig v1.Descriptor
	shared                   v1.Descriptor
}

func twoPlatforms(t *testing.T) fixture {
	t.Helper()
	f := newFake()
	shared := blob(100)
	amd := f.image(shared, blob(10))
	arm := f.image(shared, blob(20))
	amd.Platform = &v1.Platform{OS: "linux", Architecture: "amd64"}
	arm.Platform = &v1.Platform{OS: "linux", Architecture: "arm64", Variant: "v8"}
	root := f.put(types.OCIImageIndex, v1.IndexManifest{SchemaVersion: 2, MediaType: types.OCIImageIndex, Manifests: []v1.Descriptor{amd, arm},
		Annotations: map[string]string{"org.example": "kept"}})
	subject := amd
	subject.Platform = nil
	ref := f.put(types.OCIManifestSchema1, v1.Manifest{SchemaVersion: 2, MediaType: types.OCIManifestSchema1,
		Config: descOf("application/vnd.oci.empty.v1+json", []byte("{}")), Layers: []v1.Descriptor{blob(5)}, Subject: &subject})
	f.referrers[amd.Digest.String()] = []v1.Descriptor{ref}
	sig := f.image(blob(3))
	f.tags[strings.Replace(root.Digest.String(), ":", "-", 1)+".sig"] = sig
	return fixture{f: f, root: root, amd: amd, arm: arm, ref: ref, sig: sig, shared: shared}
}

func byKey(items []plugin.Item) map[string]plugin.Item {
	m := map[string]plugin.Item{}
	for _, it := range items {
		m[it.Key] = it
	}
	return m
}

func indexOf(t *testing.T, items []plugin.Item) v1.IndexManifest {
	t.Helper()
	var idx v1.IndexManifest
	if err := json.Unmarshal(byKey(items)[KeyIndex].Data, &idx); err != nil {
		t.Fatal(err)
	}
	return idx
}

// OCI-T2: the whole image: every digest once, the shared layer included;
// manifests after their children, referrers after their subject, the cosign
// signature after the index, index.json last.
func TestExpandWhole(t *testing.T) {
	x := twoPlatforms(t)
	items, err := Expand(context.Background(), x.f, x.root, Options{Referrers: true, Tag: "1.0"})
	if err != nil {
		t.Fatal(err)
	}
	m := byKey(items)
	// 2 configs, the shared layer and one of each platform, 2 manifests,
	// the index; the referrer, its config and layer; the signature, its
	// config and layer; oci-layout and index.json
	if len(items) != len(m) || len(items) != 16 {
		t.Fatalf("%d items, %d keys", len(items), len(m))
	}
	phase := func(d v1.Descriptor) int { return m[Key(d.Digest.String())].Phase }
	for name, c := range map[string][2]int{
		"the shared layer": {phase(x.shared), 0}, "a platform": {phase(x.amd), 1}, "the index": {phase(x.root), 2},
		"the referrer": {phase(x.ref), 2}, "the signature": {phase(x.sig), 3}, "index.json": {m[KeyIndex].Phase, 4}, "oci-layout": {m[KeyLayout].Phase, 0},
	} {
		if c[0] != c[1] {
			t.Errorf("%s: phase %d, want %d", name, c[0], c[1])
		}
	}
	if r := m[Key(x.root.Digest.String())]; r.Data != nil || r.ContentType != string(types.OCIImageIndex) || r.SHA256 != x.root.Digest.Hex {
		t.Errorf("the root: %+v", r)
	}
	idx := indexOf(t, items)
	if len(idx.Manifests) != 3 || idx.Manifests[0].Digest != x.root.Digest || idx.Manifests[0].Annotations["org.opencontainers.image.ref.name"] != "1.0" ||
		idx.Manifests[1].Digest != x.ref.Digest || idx.Manifests[2].Annotations["org.opencontainers.image.ref.name"] != strings.Replace(x.root.Digest.String(), ":", "-", 1)+".sig" {
		t.Errorf("index.json: %+v", idx.Manifests)
	}
	for _, it := range items {
		if it.Data != nil {
			if sum := sha256.Sum256(it.Data); hex.EncodeToString(sum[:]) != it.SHA256 || int64(len(it.Data)) != it.Size {
				t.Errorf("%s: data not its digest or size", it.Key)
			}
		}
	}
}

// OCI-T2: a subset of platforms: a rebuilt root, the same bytes every time,
// the other fields kept; the platform's referrer kept, the index's
// signature not.
func TestExpandPlatforms(t *testing.T) {
	x := twoPlatforms(t)
	o := Options{Referrers: true, Platforms: []string{"linux/amd64"}}
	a, err := Expand(context.Background(), x.f, x.root, o)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Expand(context.Background(), x.f, x.root, o)
	if !slices.EqualFunc(a, b, func(p, q plugin.Item) bool { return p.Key == q.Key && string(p.Data) == string(q.Data) }) {
		t.Fatal("two expansions differ")
	}
	m := byKey(a)
	if _, ok := m[Key(x.arm.Digest.String())]; ok {
		t.Error("arm64 copied")
	}
	if _, ok := m[Key(x.root.Digest.String())]; ok {
		t.Error("the original index copied")
	}
	if _, ok := m[Key(x.sig.Digest.String())]; ok {
		t.Error("the original index's signature copied")
	}
	if _, ok := m[Key(x.ref.Digest.String())]; !ok {
		t.Error("the amd64 referrer not copied")
	}
	root := indexOf(t, a).Manifests[0]
	r := m[Key(root.Digest.String())]
	var idx v1.IndexManifest
	if err := json.Unmarshal(r.Data, &idx); err != nil || len(idx.Manifests) != 1 || idx.Manifests[0].Digest != x.amd.Digest ||
		idx.Annotations["org.example"] != "kept" || r.Phase != 2 {
		t.Errorf("the rebuilt index: %s, %v (phase %d)", r.Data, err, r.Phase)
	}
	if _, err := Expand(context.Background(), x.f, x.root, Options{Platforms: []string{"windows/amd64"}}); plugin.ClassOf(err) != plugin.Permanent {
		t.Errorf("no such platform: %v", err)
	}
	// a variant, when given, must match
	if items, err := Expand(context.Background(), x.f, x.root, Options{Platforms: []string{"linux/arm64/v8"}}); err != nil || byKey(items)[Key(x.arm.Digest.String())].Key == "" {
		t.Errorf("linux/arm64/v8: %v", err)
	}
}

// OCI-T2: without referrers, the image only; the limits; the refusals.
func TestExpandLimits(t *testing.T) {
	x := twoPlatforms(t)
	ctx := context.Background()
	items, err := Expand(ctx, x.f, x.root, Options{})
	if err != nil || len(items) != 10 || len(indexOf(t, items).Manifests) != 1 {
		t.Errorf("no referrers: %d items, %v", len(items), err)
	}
	if _, err := Expand(ctx, x.f, x.root, Options{Referrers: true, Max: 10}); !errors.Is(err, plugin.ErrTooMany) {
		t.Errorf("max 10: %v", err)
	}
	// a manifest whose bytes are not its digest
	bad := x.f.manifests[x.amd.Digest.String()]
	x.f.manifests[x.amd.Digest.String()] = append(slices.Clone(bad), ' ')
	if _, err := Expand(ctx, x.f, x.root, Options{}); plugin.ClassOf(err) != plugin.Permanent {
		t.Errorf("a tampered manifest: %v", err)
	}
	x.f.manifests[x.amd.Digest.String()] = bad
	s1 := x.root
	s1.MediaType = types.DockerManifestSchema1Signed
	if _, err := Expand(ctx, x.f, s1, Options{}); plugin.ClassOf(err) != plugin.Permanent {
		t.Errorf("schema 1: %v", err)
	}
	// a foreign layer is referenced, not copied
	foreign := blob(7)
	foreign.MediaType = types.DockerForeignLayer
	img := x.f.image(foreign, blob(1))
	items, err = Expand(ctx, x.f, img, Options{})
	if err != nil || len(items) != 5 || byKey(items)[Key(foreign.Digest.String())].Key != "" {
		t.Errorf("a foreign layer: %d items, %v", len(items), err)
	}
	// too many referrers
	for range maxReferrersPerNode + 1 {
		x.f.referrers[img.Digest.String()] = append(x.f.referrers[img.Digest.String()], x.f.image(blob(1)))
	}
	if _, err := Expand(ctx, x.f, img, Options{Referrers: true}); plugin.ClassOf(err) != plugin.Permanent {
		t.Errorf("a referrer flood: %v", err)
	}
}

// OCI-T1, fuzzed: a reference that parses prints as its path, and keeps to
// the repository grammar.
func FuzzParseReference(f *testing.F) {
	for _, s := range []string{"library/nginx:1.27", "a@sha256:" + strings.Repeat("0", 64), "x", "../a:1", "a//b:c", "A:1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, path string) {
		r, err := ParseReference(path, false)
		if err != nil {
			return
		}
		if r.String() != path || strings.Contains(r.Repository, "..") || strings.HasPrefix(r.Repository, "/") || r.Repository == "" {
			t.Fatalf("%q gives %+v", path, r)
		}
	})
}
