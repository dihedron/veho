package oci

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/dihedron/veho/pkg/oci"
	"github.com/dihedron/veho/pkg/plugin"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

// manifestAccept are the manifests a GET accepts (schema 1 is refused).
var manifestAccept = strings.Join([]string{string(types.OCIImageIndex), string(types.OCIManifestSchema1),
	string(types.DockerManifestList), string(types.DockerManifestSchema2)}, ", ")

// split cuts a key into its reference and its layout key: the base (a
// pinned source, or a destination path) and blobs/sha256/<hex>, index.json
// or oci-layout.
func split(key string) (oci.Reference, string, error) {
	for _, k := range []string{oci.KeyIndex, oci.KeyLayout} {
		if base, ok := strings.CutSuffix(key, "/"+k); ok {
			r, err := oci.ParseReference(base, true)
			return r, k, err
		}
	}
	if i := strings.LastIndex(key, "/blobs/sha256/"); i > 0 {
		k := key[i+1:]
		if oci.DigestOfKey(k) == "" {
			return oci.Reference{}, "", plugin.Wrapf(plugin.Permanent, "oci: key %q: not a digest", key)
		}
		r, err := oci.ParseReference(key[:i], true)
		return r, k, err
	}
	return oci.Reference{}, "", plugin.Wrapf(plugin.Permanent, "oci: key %q: want <reference>/blobs/sha256/<hex>, index.json or oci-layout", key)
}

func (c *client) url(repo, kind, ref string) string {
	return c.base.String() + "/v2/" + repo + "/" + kind + "/" + ref
}

// Expand pins the reference and walks its image (veho-oci.md §3.2).
func (c *client) Expand(ctx context.Context, ref plugin.Ref, opts plugin.ExpandOptions) (plugin.Expansion, error) {
	if opts.RefName != "" {
		return plugin.Expansion{}, plugin.Wrapf(plugin.Permanent, "oci: ref_name is for an OCI layout source only")
	}
	r, err := oci.ParseReference(ref.Key, false)
	if err != nil {
		return plugin.Expansion{}, err
	}
	o, err := oci.OptionsOf(opts, r.Tag)
	if err != nil {
		return plugin.Expansion{}, err
	}
	rt, err := c.rt(ctx, r.Repository, false)
	if err != nil {
		return plugin.Expansion{}, err
	}
	id := r.Tag
	if r.Digest != "" {
		id = r.Digest
	}
	root, err := c.head(ctx, rt, r.Repository, "manifests", id)
	if err != nil {
		return plugin.Expansion{}, err
	}
	items, err := oci.Expand(ctx, &fetcher{c: c, rt: rt, repo: r.Repository}, root, o)
	if err != nil {
		return plugin.Expansion{}, err
	}
	return plugin.Expansion{Pinned: r.Repository + "@" + root.Digest.String(), Items: items}, nil
}

// head is a HEAD of a blob or manifest: its descriptor.
func (c *client) head(ctx context.Context, rt http.RoundTripper, repo, kind, id string) (v1.Descriptor, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.url(repo, kind, id), nil)
	if err != nil {
		return v1.Descriptor{}, plugin.Wrapf(plugin.Permanent, "oci: %v", err)
	}
	if kind == "manifests" {
		req.Header.Set("Accept", manifestAccept)
	}
	resp, err := (&http.Client{Transport: rt}).Do(req)
	if err != nil {
		return v1.Descriptor{}, classify("HEAD "+kind, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return v1.Descriptor{}, statusError("HEAD "+repo+" "+id, resp.StatusCode, resp.Status)
	}
	d := resp.Header.Get("Docker-Content-Digest")
	if d == "" && strings.HasPrefix(id, "sha256:") {
		d = id
	}
	h, err := v1.NewHash(d)
	if err != nil || (strings.HasPrefix(id, "sha256:") && d != id) {
		return v1.Descriptor{}, plugin.Wrapf(plugin.Permanent, "oci: HEAD %s %s: the registry gives the digest %q", repo, id, d)
	}
	return v1.Descriptor{MediaType: types.MediaType(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0])),
		Size: resp.ContentLength, Digest: h}, nil
}

// fetcher walks a registry's repository for pkg/oci.
type fetcher struct {
	c    *client
	rt   http.RoundTripper
	repo string
}

func (f *fetcher) Manifest(ctx context.Context, digest string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.c.url(f.repo, "manifests", digest), nil)
	if err != nil {
		return nil, plugin.Wrapf(plugin.Permanent, "oci: %v", err)
	}
	req.Header.Set("Accept", manifestAccept)
	resp, err := (&http.Client{Transport: f.rt}).Do(req)
	if err != nil {
		return nil, classify("GET manifest", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, statusError("GET manifest "+digest, resp.StatusCode, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, oci.MaxManifest+1))
	if err != nil {
		return nil, classify("GET manifest", err)
	}
	if len(b) > oci.MaxManifest {
		return nil, plugin.Wrapf(plugin.Permanent, "oci: manifest %s: more than %d bytes", digest, oci.MaxManifest)
	}
	return b, nil
}

func (f *fetcher) Referrers(ctx context.Context, digest string) ([]v1.Descriptor, error) {
	idx, err := remote.Referrers(f.c.reg.Repo(f.repo).Digest(digest), remote.WithTransport(f.rt), remote.WithContext(ctx))
	if err != nil {
		return nil, classify("referrers of "+digest, err)
	}
	m, err := idx.IndexManifest()
	if err != nil {
		return nil, plugin.Wrapf(plugin.Permanent, "oci: referrers of %s: %v", digest, err)
	}
	return m.Manifests, nil
}

func (f *fetcher) Tag(ctx context.Context, tag string) (*v1.Descriptor, error) {
	d, err := f.c.head(ctx, f.rt, f.repo, "manifests", tag)
	if errors.Is(err, plugin.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// Stat is a HEAD of the digest: as a blob, else as a manifest; its version
// and sha256 checksum are the digest. A layout's own files are never there.
func (c *client) Stat(ctx context.Context, ref plugin.Ref) (plugin.ObjectInfo, error) {
	r, key, err := split(ref.Key)
	if err != nil {
		return plugin.ObjectInfo{}, err
	}
	d := oci.DigestOfKey(key)
	if d == "" { // index.json tags, oci-layout is discarded
		return plugin.ObjectInfo{}, fmt.Errorf("oci: %s: %w", key, plugin.ErrNoStat)
	}
	rt, err := c.rt(ctx, r.Repository, false)
	if err != nil {
		return plugin.ObjectInfo{}, err
	}
	desc, err := c.head(ctx, rt, r.Repository, "blobs", d)
	if errors.Is(err, plugin.ErrNotFound) {
		desc, err = c.head(ctx, rt, r.Repository, "manifests", d)
	}
	if err != nil {
		return plugin.ObjectInfo{}, err
	}
	return plugin.ObjectInfo{Size: desc.Size, Version: d, Checksums: map[string]string{"sha256": desc.Digest.Hex}}, nil
}

// ReadRange is a ranged GET of the blob, else the manifest's bytes;
// ifVersion is the digest itself (veho-oci.md §3.3).
func (c *client) ReadRange(ctx context.Context, ref plugin.Ref, off, length int64, ifVersion string) (io.ReadCloser, error) {
	r, key, err := split(ref.Key)
	if err != nil {
		return nil, err
	}
	d := oci.DigestOfKey(key)
	if d == "" || (ifVersion != "" && ifVersion != d) {
		return nil, plugin.Wrapf(plugin.SourceChanged, "oci: %s is no object of the source", key)
	}
	rt, err := c.rt(ctx, r.Repository, false)
	if err != nil {
		return nil, err
	}
	body, err := c.ranged(ctx, rt, c.url(r.Repository, "blobs", d), off, length, "")
	if errors.Is(err, plugin.ErrNotFound) {
		body, err = c.ranged(ctx, rt, c.url(r.Repository, "manifests", d), off, length, manifestAccept)
	}
	if errors.Is(err, plugin.ErrNotFound) {
		return nil, plugin.Wrapf(plugin.SourceChanged, "oci: %s@%s is gone", r.Repository, d)
	}
	return body, err
}

// ranged GETs [off, off+length) of u; a server that ignores the range is
// read from the start and the bytes before off discarded.
func (c *client) ranged(ctx context.Context, rt http.RoundTripper, u string, off, length int64, accept string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, plugin.Wrapf(plugin.Permanent, "oci: %v", err)
	}
	if length > 0 {
		req.Header.Set("Range", "bytes="+strconv.FormatInt(off, 10)+"-"+strconv.FormatInt(off+length-1, 10))
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := (&http.Client{Transport: rt}).Do(req)
	if err != nil {
		return nil, classify("GET", err)
	}
	switch resp.StatusCode {
	case http.StatusPartialContent:
		return limited(resp.Body, length), nil
	case http.StatusOK:
		if _, err := io.CopyN(io.Discard, resp.Body, off); err != nil {
			_ = resp.Body.Close()
			return nil, classify("GET", err)
		}
		return limited(resp.Body, length), nil
	}
	_ = resp.Body.Close()
	return nil, statusError("GET", resp.StatusCode, resp.Status)
}

type readCloser struct {
	io.Reader
	io.Closer
}

func limited(rc io.ReadCloser, n int64) io.ReadCloser { return readCloser{io.LimitReader(rc, n), rc} }
