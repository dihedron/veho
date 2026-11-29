// Package ocitest is an OCI registry for tests: go-containerregistry's,
// with the GET of an upload session that real registries answer
// (distribution, zot) and resumes need, and images to copy.
package ocitest

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// Registry is a registry on the loopback, over plain HTTP, closed with t.
func Registry(t testing.TB) (*httptest.Server, name.Registry) {
	t.Helper()
	srv := httptest.NewServer(&statusful{next: registry.New(), ranges: map[string]string{}})
	t.Cleanup(srv.Close)
	reg, err := name.NewRegistry(strings.TrimPrefix(srv.URL, "http://"), name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	return srv, reg
}

// statusful answers GET of an upload session with its Range, recorded
// from the registry's answers to the PATCHes.
type statusful struct {
	next   http.Handler
	mu     sync.Mutex
	ranges map[string]string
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
	s.next.ServeHTTP(&recording{ResponseWriter: w, s: s, upload: strings.Contains(r.URL.Path, "/blobs/uploads/")}, r)
}

// recording notes an upload session's Range as the registry answers,
// writing through to the client.
type recording struct {
	http.ResponseWriter
	s      *statusful
	upload bool
}

func (w *recording) WriteHeader(code int) {
	h := w.Header()
	if rg := h.Get("Range"); w.upload && rg != "" {
		if u, err := url.Parse(h.Get("Location")); err == nil {
			w.s.mu.Lock()
			w.s.ranges[u.Path] = rg
			w.s.mu.Unlock()
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

// Push writes a two-platform index (linux/amd64, linux/arm64) tagged tag,
// and a referrer of its amd64 image; it returns the index's digest and the
// amd64 image's.
func Push(t testing.TB, reg name.Registry, repo, tag string) (v1.Hash, v1.Hash) {
	t.Helper()
	amd, _ := random.Image(3000, 2)
	arm, _ := random.Image(2000, 1)
	idx := mutate.AppendManifests(empty.Index,
		mutate.IndexAddendum{Add: amd, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: arm, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}})
	r := reg.Repo(repo)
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
