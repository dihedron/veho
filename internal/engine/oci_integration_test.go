//go:build integration

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/dbos-inc/dbos-transact-golang/dbos"
	"github.com/dihedron/veho/pkg/plugin"
	ocidriver "github.com/dihedron/veho/pkg/plugin/oci"
	"github.com/dihedron/veho/pkg/plugin/oci/ocitest"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// OCI-T9 (veho-oci.md §3.1, §6.2): a source's format and options are
// checked at submission, recorded with the job, and shown.
func TestSubmitSourceOptions(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.fileEndpoint(t, "files", "file", "lab-a")
	f.fileEndpoint(t, "reg", "ocisink", "lab-a")
	f.fileEndpoint(t, "d", "file", "lab-b")
	pol := []byte(`{"destinations": [{"endpoint": "d", "path": "x"}]}`)
	submit := func(src, format string, o SourceOptions) (JobStatus, error) {
		id, _, err := f.e.Submit(ctx, f.tenant, Request{CreatedBy: "key:test", SourceEndpoint: src, SourcePath: "r:1", Policy: pol,
			SourceFormat: format, SourceOptions: o})
		if err != nil {
			return JobStatus{}, err
		}
		if err := dbos.CancelWorkflow(f.e.dbos, JobWorkflowID(id)); err != nil {
			t.Fatal(err)
		}
		return f.e.Status(ctx, f.tenant, id)
	}
	for name, c := range map[string]struct {
		src, format string
		o           SourceOptions
	}{
		"options on a file source":  {"files", "", SourceOptions{Platforms: []string{"linux/amd64"}}},
		"ref_name without a layout": {"reg", "", SourceOptions{RefName: "v1"}},
		"a bad platform":            {"reg", "", SourceOptions{Platforms: []string{"linux"}}},
		"bad referrers":             {"reg", "", SourceOptions{Referrers: "some"}},
		"an unknown format":         {"files", "tar", SourceOptions{}},
	} {
		if _, err := submit(c.src, c.format, c.o); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	s, err := submit("reg", "", SourceOptions{Platforms: []string{"linux/amd64", "linux/arm64/v8"}, Referrers: "none"})
	if err != nil || !slices.Equal(s.SourceOptions.Platforms, []string{"linux/amd64", "linux/arm64/v8"}) || s.SourceOptions.Referrers != "none" {
		t.Errorf("an OCI source's options: %+v, %v", s.SourceOptions, err)
	}
	if _, err := submit("files", "", SourceOptions{}); err != nil {
		t.Errorf("no options: %v", err)
	}
}

// ociDriver is the oci driver on the loopback, over plain HTTP.
func ociDriver(t *testing.T) plugin.Driver {
	t.Helper()
	d, err := ocidriver.Factory(json.RawMessage(`{"allow_cidrs": ["127.0.0.0/8"], "plaintext": true}`))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// registryEndpoint adds an oci endpoint on a new test registry.
func (f fixture) registryEndpoint(t *testing.T, name, loc string) name.Registry {
	t.Helper()
	srv, reg := ocitest.Registry(t)
	f.endpoint(t, name, "oci", loc, map[string]string{"url": srv.URL}, "")
	return reg
}

// OCI-T4: registry to registry: the whole image keeps its digest and its
// tag; a second copy skips every blob and manifest unread; a subset of
// platforms is a rebuilt index of those platforms, the platform's referrer
// kept.
func TestOCIRegistryToRegistry(t *testing.T) {
	f := setup(t)
	src := f.registryEndpoint(t, "source", "lab-a")
	dst := f.registryEndpoint(t, "reg", "lab-b")
	root, amd := ocitest.Push(t, src, "team/app", "1.0")
	f.launch(t)
	pol := `{"destinations": [{"endpoint": "reg", "path": "copy/app"}]}`
	job := f.submitSet(t, "team/app:1.0", pol)
	if s := f.wait(t, job, isSettled); s.State != "SUCCEEDED" || s.Objects < 10 {
		for _, tr := range f.transfers(t, job) {
			if tr.State != "SUCCEEDED" {
				t.Logf("%s %s %s", tr.Object, tr.State, tr.LastError)
			}
		}
		t.Fatalf("job: %s, %d objects, %s", s.State, s.Objects, s.LastError)
	}
	if d, err := remote.Head(dst.Repo("copy/app").Tag("1.0")); err != nil || d.Digest != root {
		t.Fatalf("the copy: %v, %v, want %s", d, err, root)
	}
	if refs, err := remote.Referrers(dst.Repo("copy/app").Digest(amd.String())); err != nil {
		t.Error(err)
	} else if m, _ := refs.IndexManifest(); len(m.Manifests) != 1 {
		t.Errorf("%d referrers of the amd64 image", len(m.Manifests))
	}
	again := f.submitSet(t, "team/app:1.0", pol)
	if s := f.wait(t, again, isSettled); s.State != "SUCCEEDED" {
		t.Fatalf("again: %s %s", s.State, s.LastError)
	}
	for _, tr := range f.setTransfers(t, again) {
		inline := tr.Key == "index.json" || tr.Key == "oci-layout"
		if !inline && tr.Skipped != "content" {
			t.Errorf("a second copy wrote %s (%q)", tr.Key, tr.Skipped)
		}
	}
	id, _, err := f.e.Submit(context.Background(), f.tenant, Request{CreatedBy: "key:test", SourceEndpoint: "source", SourcePath: "team/app@" + root.String(),
		Policy: []byte(`{"destinations": [{"endpoint": "reg", "path": "sub/app:amd64"}]}`), SourceOptions: SourceOptions{Platforms: []string{"linux/amd64"}}})
	if err != nil {
		t.Fatal(err)
	}
	if s := f.wait(t, id, isSettled); s.State != "SUCCEEDED" {
		t.Fatalf("subset: %s %s", s.State, s.LastError)
	}
	idx, err := remote.Index(dst.Repo("sub/app").Tag("amd64"))
	if err != nil {
		t.Fatal(err)
	}
	if m, _ := idx.IndexManifest(); len(m.Manifests) != 1 || m.Manifests[0].Digest != amd {
		t.Errorf("the subset: %+v", m)
	}
}

// OCI-T5: registry to a layout on file, then the layout (format
// oci-layout) to another registry: the same digest.
func TestOCILayout(t *testing.T) {
	f := setup(t)
	src := f.registryEndpoint(t, "source", "lab-a")
	dir := f.fileEndpoint(t, "files", "file", "lab-b")
	back := f.registryEndpoint(t, "back", "lab-b")
	root, _ := ocitest.Push(t, src, "team/app", "2.0")
	f.launch(t)
	job := f.submitSet(t, "team/app:2.0", `{"destinations": [{"endpoint": "files", "path": "layouts/app"}]}`)
	if s := f.wait(t, job, isSettled); s.State != "SUCCEEDED" {
		t.Fatalf("to the layout: %s %s", s.State, s.LastError)
	}
	for _, name := range []string{"index.json", "oci-layout", "blobs/sha256/" + root.Hex} {
		if _, err := os.Stat(filepath.Join(dir, "layouts", "app", filepath.FromSlash(name))); err != nil {
			t.Errorf("the layout lacks %s: %v", name, err)
		}
	}
	id, _, err := f.e.Submit(context.Background(), f.tenant, Request{CreatedBy: "key:test", SourceEndpoint: "files", SourcePath: "layouts/app",
		SourceFormat: "oci-layout", Policy: []byte(`{"destinations": [{"endpoint": "back", "path": "team/app"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	if s := f.wait(t, id, isSettled); s.State != "SUCCEEDED" {
		t.Fatalf("from the layout: %s %s", s.State, s.LastError)
	}
	if d, err := remote.Head(back.Repo("team/app").Tag("2.0")); err != nil || d.Digest != root {
		t.Fatalf("back in a registry: %v, %v, want %s", d, err, root)
	}
}
