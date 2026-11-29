package oci

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dihedron/veho/pkg/oci"
	"github.com/dihedron/veho/pkg/plugin"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

func TestEdges(t *testing.T) {
	d := "sha256:" + strings.Repeat("a", 64)
	if r, err := (Driver{}).ParseRef("oci://team/app:1"); err != nil || r.Key != "team/app:1" {
		t.Errorf("ParseRef: %+v, %v", r, err)
	}
	if _, err := (Driver{}).ParseRef("s3://x"); plugin.ClassOf(err) != plugin.Permanent {
		t.Errorf("ParseRef of another scheme: %v", err)
	}
	for key, want := range map[string]string{"r:1/" + oci.Key(d): oci.Key(d), "a/b/index.json": "index.json", "a/oci-layout": "oci-layout"} {
		if _, k, err := split(key); err != nil || k != want {
			t.Errorf("split(%q): %q, %v", key, k, err)
		}
	}
	for _, key := range []string{"r:1/blobs/sha256/xyz", "r:1/other", "/blobs/sha256/" + strings.Repeat("a", 64)} {
		if _, _, err := split(key); plugin.ClassOf(err) != plugin.Permanent {
			t.Errorf("split(%q): %v", key, err)
		}
	}
	for code, class := range map[int]plugin.Class{429: plugin.Transient, 503: plugin.Transient, 416: plugin.ResumeInvalid, 401: plugin.Permanent} {
		if c := plugin.ClassOf(statusError("x", code, "")); c != class {
			t.Errorf("%d: %v, want %v", code, c, class)
		}
	}
	if !errors.Is(statusError("x", 404, ""), plugin.ErrNotFound) {
		t.Error("404 is not ErrNotFound")
	}
	for h, want := range map[string]int64{"0-0": 0, "0-99": 100, "bytes=0-9": 10, "": 0, "junk": 0} {
		if got := rangeEnd(h); got != want {
			t.Errorf("rangeEnd(%q) = %d, want %d", h, got, want)
		}
	}
	if classify("x", nil) != nil || plugin.ClassOf(classify("x", errors.New("boom"))) != plugin.Transient {
		t.Error("classify")
	}
}

// A registry that ignores Range is read from the start; a destination by
// digest, ref_name on a registry and a manifest too large are refused;
// Delete removes (a blob already gone answers 404 on real registries;
// go-containerregistry's answers 500, so it is not tested here).
func TestRegistryEdges(t *testing.T) {
	l := newLab(t)
	ctx := context.Background()
	c := l.open(t)
	data := make([]byte, 3000)
	_, _ = rand.Read(data)
	dg := descOf(data)
	key := "r/b:1/" + oci.Key(dg)
	up, err := c.Begin(ctx, plugin.Ref{Key: key}, plugin.ObjectInfo{Size: 3000}, plugin.PutOptions{ContentType: string(types.OCILayer), PartSize: 3000})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = up.WritePart(ctx, 0, bytes.NewReader(data), 3000)
	if parts, _ := up.ListParts(ctx); len(parts) != 1 {
		t.Errorf("%d parts", len(parts))
	}
	if _, err := up.Commit(ctx, nil); err != nil {
		t.Fatal(err)
	}
	// no range: the whole body, the head discarded
	cl := c.(*client)
	rt, _ := cl.rt(ctx, "r/b", false)
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(data) }))
	defer plain.Close()
	body, err := cl.ranged(ctx, http.DefaultTransport, plain.URL, 1000, 500, "")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(body)
	if !bytes.Equal(got, data[1000:1500]) {
		t.Error("the range of a server ignoring Range")
	}
	_ = rt
	r, err := c.ReadRange(ctx, plugin.Ref{Key: key}, 100, 50, dg)
	if err != nil {
		t.Fatal(err)
	}
	got, _ = io.ReadAll(r)
	if !bytes.Equal(got, data[100:150]) {
		t.Error("a ranged blob read")
	}
	if _, err := c.ReadRange(ctx, plugin.Ref{Key: key}, 0, 1, "sha256:"+strings.Repeat("0", 64)); plugin.ClassOf(err) != plugin.SourceChanged {
		t.Errorf("another version: %v", err)
	}
	if _, err := c.Begin(ctx, plugin.Ref{Key: "r/b@" + dg + "/" + oci.Key(dg)}, plugin.ObjectInfo{Size: 1}, plugin.PutOptions{PartSize: 1}); plugin.ClassOf(err) != plugin.Permanent {
		t.Errorf("a destination by digest: %v", err)
	}
	if _, err := c.Begin(ctx, plugin.Ref{Key: "r/b:1/" + oci.Key(dg)}, plugin.ObjectInfo{Size: oci.MaxManifest + 1}, plugin.PutOptions{ContentType: string(types.OCIManifestSchema1), PartSize: 1}); plugin.ClassOf(err) != plugin.Permanent {
		t.Errorf("a manifest too large: %v", err)
	}
	if _, err := c.(plugin.Expander).Expand(ctx, plugin.Ref{Key: "r/b:1"}, plugin.ExpandOptions{RefName: "x"}); plugin.ClassOf(err) != plugin.Permanent {
		t.Errorf("ref_name on a registry: %v", err)
	}
	if err := c.Delete(ctx, plugin.Ref{Key: key}); err != nil {
		t.Errorf("Delete: %v", err)
	}
	if _, err := remote.Head(l.reg.Repo("r/b").Digest(dg)); err == nil {
		t.Error("the blob is still there")
	}
	if err := c.Delete(ctx, plugin.Ref{Key: "r/b:1/index.json"}); err != nil {
		t.Errorf("Delete of index.json: %v", err)
	}
	if err := up.Abort(ctx); err != nil {
		t.Errorf("Abort: %v", err)
	}
}
