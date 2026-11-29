package oci

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/dihedron/veho/pkg/oci"
	"github.com/dihedron/veho/pkg/plugin"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// statusful adds what go-containerregistry's registry lacks: GET of an
// upload session, its Range, as distribution and zot answer it.
type statusful struct {
	next   http.Handler
	mu     sync.Mutex
	ranges map[string]string // by session path
}

func (s *statusful) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/blobs/uploads/") {
		s.mu.Lock()
		rg, ok := s.ranges[r.URL.Path]
		s.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Location", r.URL.Path)
		w.Header().Set("Range", rg)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	rec := httptest.NewRecorder()
	s.next.ServeHTTP(rec, r)
	if rg := rec.Header().Get("Range"); rg != "" && strings.Contains(r.URL.Path, "/blobs/uploads/") {
		if u, err := url.Parse(rec.Header().Get("Location")); err == nil {
			s.mu.Lock()
			s.ranges[u.Path] = rg
			s.mu.Unlock()
		}
	}
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(rec.Body.Bytes())
}

type lab struct {
	srv *httptest.Server
	reg name.Registry
	d   plugin.Driver
}

func newLab(t *testing.T) lab {
	t.Helper()
	srv := httptest.NewServer(&statusful{next: registry.New(), ranges: map[string]string{}})
	t.Cleanup(srv.Close)
	d, err := Factory(json.RawMessage(`{"allow_cidrs": ["127.0.0.0/8"], "plaintext": true}`))
	if err != nil {
		t.Fatal(err)
	}
	reg, _ := name.NewRegistry(strings.TrimPrefix(srv.URL, "http://"), name.Insecure)
	return lab{srv: srv, reg: reg, d: d}
}

func (l lab) open(t *testing.T) plugin.Client {
	t.Helper()
	cfg, _ := json.Marshal(map[string]string{"url": l.srv.URL})
	c, err := l.d.Open(context.Background(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// push writes a two-platform index tagged tag, a referrer of its amd64
// image, and returns the index's digest and the amd64 image's.
func (l lab) push(t *testing.T, repo, tag string) (v1.Hash, v1.Hash) {
	t.Helper()
	amd, _ := random.Image(3000, 2)
	arm, _ := random.Image(2000, 1)
	idx := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}})
	r := l.reg.Repo(repo)
	if err := remote.WriteIndex(r.Tag(tag), idx); err != nil {
		t.Fatal(err)
	}
	ad, _ := amd.Digest()
	am, _ := amd.MediaType()
	as, _ := amd.Size()
	sbom, _ := random.Image(500, 1)
	sbom = mutate.Subject(sbom, v1.Descriptor{MediaType: am, Digest: ad, Size: as}).(v1.Image)
	sd, _ := sbom.Digest()
	if err := remote.Write(r.Digest(sd.String()), sbom); err != nil {
		t.Fatal(err)
	}
	id, _ := idx.Digest()
	return id, ad
}

// copyAll copies a source's expansion into dst under base, phase by phase,
// in parts of partSize, as the engine does.
func copyAll(t *testing.T, src, dst plugin.Client, e plugin.Expansion, base string, partSize int64, overwrite string) error {
	t.Helper()
	ctx := context.Background()
	items := slices.Clone(e.Items)
	slices.SortStableFunc(items, func(a, b plugin.Item) int { return a.Phase - b.Phase })
	for _, it := range items {
		data := it.Data
		if data == nil {
			r, err := src.ReadRange(ctx, plugin.Ref{Key: plugin.Join(e.Pinned, it.Key)}, 0, it.Size, it.Version)
			if err != nil {
				return err
			}
			data, _ = io.ReadAll(r)
			_ = r.Close()
		}
		up, err := dst.Begin(ctx, plugin.Ref{Key: plugin.Join(base, it.Key)}, plugin.ObjectInfo{Size: it.Size},
			plugin.PutOptions{ContentType: it.ContentType, PartSize: partSize, Overwrite: overwrite})
		if err != nil {
			return err
		}
		for n, off := 0, int64(0); off < int64(len(data)); n, off = n+1, off+partSize {
			end := min(off+partSize, int64(len(data)))
			if _, err := up.WritePart(ctx, n, bytes.NewReader(data[off:end]), end-off); err != nil {
				return err
			}
		}
		if _, err := up.Commit(ctx, nil); err != nil {
			return err
		}
	}
	return nil
}

// OCI-T3: an image expanded from the registry and copied into another
// repository in chunks keeps its digest; its referrer comes along; every
// blob's Stat gives its digest.
func TestCopy(t *testing.T) {
	l := newLab(t)
	ctx := context.Background()
	root, amd := l.push(t, "src/app", "1.0")
	c := l.open(t)
	e, err := c.(plugin.Expander).Expand(ctx, plugin.Ref{Key: "src/app:1.0"}, plugin.ExpandOptions{Max: 100})
	if err != nil {
		t.Fatal(err)
	}
	if e.Pinned != "src/app@"+root.String() {
		t.Errorf("pinned %q", e.Pinned)
	}
	if err := copyAll(t, c, c, e, "dst/app:2.0", 1000, ""); err != nil {
		t.Fatal(err)
	}
	got, err := remote.Head(l.reg.Repo("dst/app").Tag("2.0"))
	if err != nil || got.Digest != root {
		t.Fatalf("the copy: %v, %v; want %s", got, err, root)
	}
	refs, err := remote.Referrers(l.reg.Repo("dst/app").Digest(amd.String()))
	if m, _ := refs.IndexManifest(); err != nil || len(m.Manifests) != 1 {
		t.Errorf("the referrer: %v", err)
	}
	for _, it := range e.Items {
		if it.Data != nil {
			continue
		}
		info, err := c.Stat(ctx, plugin.Ref{Key: plugin.Join("dst/app:2.0", it.Key)})
		if err != nil || info.Checksums["sha256"] != it.SHA256 || info.Size != it.Size {
			t.Errorf("%s: %+v, %v", it.Key, info, err)
		}
	}
	if _, err := c.Stat(ctx, plugin.Ref{Key: "dst/app:2.0/index.json"}); !errors.Is(err, plugin.ErrNotFound) {
		t.Errorf("Stat of index.json: %v", err)
	}
	// a subset: the arm64 image is not copied, the root is rebuilt
	e, err = c.(plugin.Expander).Expand(ctx, plugin.Ref{Key: "src/app@" + root.String()}, plugin.ExpandOptions{Max: 100, Platforms: []string{"linux/amd64"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := copyAll(t, c, c, e, "sub/app:1.0", 1000, ""); err != nil {
		t.Fatal(err)
	}
	idx, err := remote.Index(l.reg.Repo("sub/app").Tag("1.0"))
	if m, _ := idx.IndexManifest(); err != nil || len(m.Manifests) != 1 || m.Manifests[0].Digest != amd {
		t.Errorf("the subset: %v", err)
	}
}

// OCI-T3: a chunked upload resumed by another client from its token skips
// the chunks the registry holds; a dropped session is ResumeInvalid.
func TestResume(t *testing.T) {
	l := newLab(t)
	ctx := context.Background()
	data := make([]byte, 2500)
	_, _ = rand.Read(data)
	d := descOf(data)
	key := "r/b:1/" + oci.Key(d)
	up, err := l.open(t).Begin(ctx, plugin.Ref{Key: key}, plugin.ObjectInfo{Size: 2500}, plugin.PutOptions{ContentType: string(types.OCILayer), PartSize: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.WritePart(ctx, 0, bytes.NewReader(data[:1000]), 1000); err != nil {
		t.Fatal(err)
	}
	if _, err := up.WritePart(ctx, 1, bytes.NewReader(data[1000:2000]), 1000); err != nil {
		t.Fatal(err)
	}
	again, err := l.open(t).Resume(ctx, plugin.Ref{Key: key}, up.Token())
	if err != nil {
		t.Fatal(err)
	}
	if parts, _ := again.ListParts(ctx); len(parts) != 2 {
		t.Errorf("%d parts held, want 2", len(parts))
	}
	for n, p := range [][]byte{data[:1000], data[1000:2000], data[2000:]} { // the first two skipped
		if _, err := again.WritePart(ctx, n, bytes.NewReader(p), int64(len(p))); err != nil {
			t.Fatalf("part %d: %v", n, err)
		}
	}
	if _, err := again.Commit(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if info, err := l.open(t).Stat(ctx, plugin.Ref{Key: key}); err != nil || info.Size != 2500 {
		t.Errorf("the blob: %+v, %v", info, err)
	}
	var tok blobToken
	_ = json.Unmarshal(up.Token(), &tok)
	tok.Loc = l.srv.URL + "/v2/r/b/blobs/uploads/gone"
	b, _ := json.Marshal(tok)
	if _, err := l.open(t).Resume(ctx, plugin.Ref{Key: key}, b); plugin.ClassOf(err) != plugin.ResumeInvalid {
		t.Errorf("a dropped session: %v", err)
	}
	// a wrong digest is Integrity
	bad := make([]byte, 10)
	up, _ = l.open(t).Begin(ctx, plugin.Ref{Key: key}, plugin.ObjectInfo{Size: 10}, plugin.PutOptions{ContentType: string(types.OCILayer), PartSize: 1000})
	_, _ = up.WritePart(ctx, 0, bytes.NewReader(bad), 10)
	if _, err := up.Commit(ctx, nil); plugin.ClassOf(err) != plugin.Integrity {
		t.Errorf("a wrong digest: %v", err)
	}
}

// OCI-T7: the tag is written last, by index.json; a tag pointing elsewhere
// is refused with overwrite fail, left with skip, moved with replace.
func TestTag(t *testing.T) {
	l := newLab(t)
	ctx := context.Background()
	l.push(t, "src/a", "1")
	other, _ := l.push(t, "dst/a", "1") // the destination's tag points elsewhere
	c := l.open(t)
	e, err := c.(plugin.Expander).Expand(ctx, plugin.Ref{Key: "src/a:1"}, plugin.ExpandOptions{Max: 100})
	if err != nil {
		t.Fatal(err)
	}
	root, _ := v1.NewHash(strings.TrimPrefix(e.Pinned, "src/a@"))
	head := func() v1.Hash { d, _ := remote.Head(l.reg.Repo("dst/a").Tag("1")); return d.Digest }
	if err := copyAll(t, c, c, e, "dst/a:1", 1<<20, ""); plugin.ClassOf(err) != plugin.Permanent || head() != other {
		t.Errorf("overwrite fail: %v, the tag at %s", err, head())
	}
	if err := copyAll(t, c, c, e, "dst/a:1", 1<<20, "skip"); err != nil || head() != other {
		t.Errorf("overwrite skip: %v, the tag at %s", err, head())
	}
	if err := copyAll(t, c, c, e, "dst/a:1", 1<<20, "replace"); err != nil || head() != root {
		t.Errorf("overwrite replace: %v, the tag at %s", err, head())
	}
	if err := copyAll(t, c, c, e, "dst/a:1", 1<<20, ""); err != nil {
		t.Errorf("a tag already at the root: %v", err)
	}
}

// OCI-T6: credentials stay on the registry and its realms; redirects are
// followed only for blob reads, without credentials.
func TestGuard(t *testing.T) {
	var seen []*http.Request
	next := roundTripper(func(r *http.Request) (*http.Response, error) {
		seen = append(seen, r)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})
	g := &guard{next: next, host: "reg.example", realms: []string{"https://auth.example/token"}}
	do := func(method, u string, redirectOf *http.Request) error {
		req, _ := http.NewRequest(method, u, nil)
		req.Header.Set("Authorization", "Bearer x")
		if redirectOf != nil {
			req.Response = &http.Response{Request: redirectOf}
		}
		_, err := g.RoundTrip(req)
		return err
	}
	if do("GET", "https://reg.example/v2/a/manifests/1", nil) != nil || do("GET", "https://auth.example/token?scope=x", nil) != nil {
		t.Error("the registry or its realm refused")
	}
	if err := do("GET", "https://evil.example/token", nil); plugin.ClassOf(err) != plugin.Permanent {
		t.Errorf("an unlisted host: %v", err)
	}
	blob, _ := http.NewRequest("GET", "https://reg.example/v2/a/blobs/sha256:00", nil)
	if err := do("GET", "https://cdn.example/x", blob); err != nil || seen[len(seen)-1].Header.Get("Authorization") != "" {
		t.Errorf("a blob redirect: %v, its credentials %q", err, seen[len(seen)-1].Header.Get("Authorization"))
	}
	man, _ := http.NewRequest("GET", "https://reg.example/v2/a/manifests/1", nil)
	if err := do("GET", "https://reg.example/elsewhere", man); plugin.ClassOf(err) != plugin.Permanent {
		t.Errorf("a manifest redirect: %v", err)
	}
	if _, err := Factory(json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	d, _ := Factory(json.RawMessage(`{}`))
	for _, cfg := range []string{`{"url": "http://reg.example"}`, `{"url": "https://reg.example/v2"}`, `{"url": "https://u:p@reg.example"}`,
		`{"url": "https://reg.example", "token_realms": ["ftp://x"]}`, `{"url": "https://reg.example", "extra": 1}`} {
		if err := d.(plugin.ConfigChecker).CheckConfig(context.Background(), plugin.Config(cfg)); plugin.ClassOf(err) != plugin.Permanent {
			t.Errorf("%s: %v", cfg, err)
		}
	}
	for _, creds := range []plugin.Credentials{{"username": "u"}, {"token": "t", "username": "u"}, {"other": "x"}} {
		if _, err := d.Open(context.Background(), plugin.Config(`{"url": "https://reg.example"}`), creds); plugin.ClassOf(err) != plugin.Permanent {
			t.Errorf("%v: %v", creds, err)
		}
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func descOf(b []byte) string {
	h, _, _ := v1.SHA256(bytes.NewReader(b))
	return h.String()
}
