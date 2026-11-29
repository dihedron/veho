package oci

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/dihedron/veho/pkg/oci"
	"github.com/dihedron/veho/pkg/plugin"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const refName = "org.opencontainers.image.ref.name"

// Begin starts the upload of a layout key under a destination repository
// (veho-oci.md §4.2): a blob is an upload session; a manifest, index.json
// and oci-layout are held in memory until Commit.
func (c *client) Begin(ctx context.Context, ref plugin.Ref, info plugin.ObjectInfo, opts plugin.PutOptions) (plugin.Upload, error) {
	r, key, err := split(ref.Key)
	if err != nil {
		return nil, err
	}
	if r.Digest != "" {
		return nil, plugin.Wrapf(plugin.Permanent, "oci: a destination is <repository>[:<tag>], not a digest")
	}
	if info.Size < 0 || (opts.PartSize <= 0 && info.Size > 0) {
		return nil, plugin.Wrapf(plugin.Permanent, "oci: an upload needs its size and part size")
	}
	d := oci.DigestOfKey(key)
	media := types.MediaType(opts.ContentType)
	if d == "" || isManifest(media) {
		if info.Size > oci.MaxManifest {
			return nil, plugin.Wrapf(plugin.Permanent, "oci: %s: %d bytes, more than a manifest's %d", key, info.Size, oci.MaxManifest)
		}
		return &memUpload{c: c, ref: r, key: key, digest: d, media: media, size: info.Size, partSize: opts.PartSize, overwrite: opts.Overwrite}, nil
	}
	rt, err := c.rt(ctx, r.Repository, true)
	if err != nil {
		return nil, err
	}
	// shortcut: no cross-repository mount yet (veho-oci.md §4.2); the
	// content-addressed skip already avoids blobs the repository holds
	resp, err := c.do(ctx, rt, http.MethodPost, c.base.String()+"/v2/"+r.Repository+"/blobs/uploads/", nil, -1, nil)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return nil, statusError("POST upload", resp.StatusCode, resp.Status)
	}
	loc, err := c.location(resp)
	if err != nil {
		return nil, err
	}
	return &blobUpload{c: c, rt: rt, tok: blobToken{Repo: r.Repository, Digest: d, Loc: loc, Size: info.Size, PartSize: opts.PartSize}, loc: loc}, nil
}

func isManifest(mt types.MediaType) bool {
	switch mt {
	case types.OCIImageIndex, types.OCIManifestSchema1, types.DockerManifestList, types.DockerManifestSchema2:
		return true
	}
	return false
}

// do sends a request through rt; length -1 is unknown.
func (c *client) do(ctx context.Context, rt http.RoundTripper, method, u string, body io.Reader, length int64, hdr map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, plugin.Wrapf(plugin.Permanent, "oci: %v", err)
	}
	if length >= 0 {
		req.ContentLength = length
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Transport: rt}).Do(req)
	if err != nil {
		return nil, classify(method, err)
	}
	return resp, nil
}

// location is an upload session's URL, absolute, on the registry.
func (c *client) location(resp *http.Response) (string, error) {
	l := resp.Header.Get("Location")
	u, err := url.Parse(l)
	if l == "" || err != nil {
		return "", plugin.Wrapf(plugin.Permanent, "oci: the registry gives no upload location")
	}
	abs := c.base.ResolveReference(u)
	if abs.Host != c.base.Host {
		return "", plugin.Wrapf(plugin.Permanent, "oci: the registry gives an upload location on %s", abs.Host)
	}
	return abs.String(), nil
}

// blobToken is a blob upload's Token: its session as begun.
type blobToken struct {
	Repo     string `json:"repo"`
	Digest   string `json:"digest"`
	Loc      string `json:"loc"`
	Size     int64  `json:"size"`
	PartSize int64  `json:"part_size"`
}

// blobUpload is an upload session; its chunks are written in order.
type blobUpload struct {
	c   *client
	rt  http.RoundTripper
	tok blobToken
	loc string // the session's URL now
	off int64  // the bytes the registry holds
}

func (u *blobUpload) Token() []byte { b, _ := json.Marshal(u.tok); return b }

// Resume asks the session where it is (its Range), from the URL it began
// with; a session the registry dropped is ResumeInvalid.
func (c *client) Resume(ctx context.Context, ref plugin.Ref, token []byte) (plugin.Upload, error) {
	var t blobToken
	if err := json.Unmarshal(token, &t); err != nil || t.Loc == "" {
		// a manifest's upload is in memory: it begins again
		return nil, plugin.Wrapf(plugin.ResumeInvalid, "oci: no session to resume")
	}
	if u, err := url.Parse(t.Loc); err != nil || u.Host != c.base.Host {
		return nil, plugin.Wrapf(plugin.ResumeInvalid, "oci: the token's session is not on the registry")
	}
	rt, err := c.rt(ctx, t.Repo, true)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(ctx, rt, http.MethodGet, t.Loc, nil, -1, nil)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return nil, plugin.Wrapf(plugin.ResumeInvalid, "oci: the upload session is gone: %s", resp.Status)
	}
	up := &blobUpload{c: c, rt: rt, tok: t, loc: t.Loc}
	if l, err := c.location(resp); err == nil {
		up.loc = l
	}
	up.off = rangeEnd(resp.Header.Get("Range"))
	return up, nil
}

// rangeEnd is the bytes a Range header "0-<last>" says the registry holds;
// "0-0" is taken for none (a byte too few is refused by the registry at
// the next chunk, so the upload begins again, never corrupts).
func rangeEnd(h string) int64 {
	_, last, ok := strings.Cut(strings.TrimPrefix(h, "bytes="), "-")
	n, err := strconv.ParseInt(last, 10, 64)
	if !ok || err != nil || n <= 0 {
		return 0
	}
	return n + 1
}

// WritePart sends part partNo as the next chunk; a part the registry
// already holds is skipped, a gap is ResumeInvalid.
func (u *blobUpload) WritePart(ctx context.Context, partNo int, r io.Reader, length int64) (plugin.PartResult, error) {
	off := int64(partNo) * u.tok.PartSize
	switch {
	case off+length <= u.off:
		_, _ = io.Copy(io.Discard, r)
		return plugin.PartResult{PartNo: partNo, Size: length}, nil
	case off != u.off:
		return plugin.PartResult{}, plugin.Wrapf(plugin.ResumeInvalid, "oci: part %d at %d, the session is at %d", partNo, off, u.off)
	case length == 0:
		return plugin.PartResult{PartNo: partNo}, nil
	}
	resp, err := u.c.do(ctx, u.rt, http.MethodPatch, u.loc, r, length, map[string]string{
		"Content-Type": "application/octet-stream", "Content-Range": fmt.Sprintf("%d-%d", off, off+length-1)})
	if err != nil {
		return plugin.PartResult{}, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return plugin.PartResult{}, statusError("PATCH upload", resp.StatusCode, resp.Status)
	}
	if l, err := u.c.location(resp); err == nil {
		u.loc = l
	}
	u.off = off + length
	return plugin.PartResult{PartNo: partNo, Size: length}, nil
}

// ListParts are the whole parts the session holds.
func (u *blobUpload) ListParts(context.Context) ([]plugin.PartResult, error) {
	var out []plugin.PartResult
	for n, off := 0, int64(0); u.tok.PartSize > 0 && off < u.off; n, off = n+1, off+u.tok.PartSize {
		size := min(u.tok.PartSize, u.tok.Size-off)
		if off+size > u.off {
			break
		}
		out = append(out, plugin.PartResult{PartNo: n, Size: size})
	}
	return out, nil
}

// Commit closes the session with the digest, which the registry checks.
func (u *blobUpload) Commit(ctx context.Context, _ []plugin.PartResult) (plugin.ObjectInfo, error) {
	sep := "?"
	if strings.Contains(u.loc, "?") {
		sep = "&"
	}
	resp, err := u.c.do(ctx, u.rt, http.MethodPut, u.loc+sep+"digest="+url.QueryEscape(u.tok.Digest), nil, 0, nil)
	if err != nil {
		return plugin.ObjectInfo{}, err
	}
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusCreated:
	case http.StatusBadRequest:
		return plugin.ObjectInfo{}, plugin.Wrapf(plugin.Integrity, "oci: the registry refused the digest %s: %s", u.tok.Digest, resp.Status)
	default:
		return plugin.ObjectInfo{}, statusError("PUT upload", resp.StatusCode, resp.Status)
	}
	return plugin.ObjectInfo{Size: u.tok.Size, Version: u.tok.Digest, Checksums: map[string]string{"sha256": strings.TrimPrefix(u.tok.Digest, "sha256:")}}, nil
}

func (u *blobUpload) Abort(ctx context.Context) error {
	if resp, err := u.c.do(ctx, u.rt, http.MethodDelete, u.loc, nil, -1, nil); err == nil {
		_ = resp.Body.Close()
	}
	return nil
}

// memUpload is a manifest, index.json or oci-layout, held until Commit.
type memUpload struct {
	c         *client
	ref       oci.Reference
	key       string
	digest    string
	media     types.MediaType
	size      int64
	partSize  int64
	overwrite string
	buf       bytes.Buffer
}

func (*memUpload) Token() []byte { return []byte("{}") }

func (u *memUpload) WritePart(_ context.Context, partNo int, r io.Reader, length int64) (plugin.PartResult, error) {
	off := int64(partNo) * u.partSize
	switch {
	case off+length <= int64(u.buf.Len()):
		_, _ = io.Copy(io.Discard, r)
	case off != int64(u.buf.Len()):
		return plugin.PartResult{}, plugin.Wrapf(plugin.ResumeInvalid, "oci: part %d out of order", partNo)
	default:
		if _, err := io.CopyN(&u.buf, r, length); err != nil {
			return plugin.PartResult{}, plugin.Wrapf(plugin.Transient, "oci: %v", err)
		}
	}
	return plugin.PartResult{PartNo: partNo, Size: length}, nil
}

func (u *memUpload) ListParts(context.Context) ([]plugin.PartResult, error) { return nil, nil }

func (u *memUpload) Abort(context.Context) error { u.buf.Reset(); return nil }

// rawManifest is a manifest's bytes, as go-containerregistry pushes them.
type rawManifest struct {
	raw   []byte
	media types.MediaType
}

func (m rawManifest) RawManifest() ([]byte, error)        { return m.raw, nil }
func (m rawManifest) MediaType() (types.MediaType, error) { return m.media, nil }

// Commit pushes a manifest by digest (its subject's fallback tag updated
// by go-containerregistry when the registry has no Referrers API), tags
// what index.json names, and discards oci-layout.
func (u *memUpload) Commit(ctx context.Context, _ []plugin.PartResult) (plugin.ObjectInfo, error) {
	raw := u.buf.Bytes()
	sum := sha256.Sum256(raw)
	info := plugin.ObjectInfo{Size: int64(len(raw)), Version: "sha256:" + hex.EncodeToString(sum[:]), Checksums: map[string]string{"sha256": hex.EncodeToString(sum[:])}}
	if int64(len(raw)) != u.size {
		return plugin.ObjectInfo{}, plugin.Wrapf(plugin.Integrity, "oci: %s: %d bytes, not %d", u.key, len(raw), u.size)
	}
	switch u.key {
	case oci.KeyLayout:
		return info, nil
	case oci.KeyIndex:
		return info, u.tag(ctx, raw)
	}
	if info.Version != u.digest {
		return plugin.ObjectInfo{}, plugin.Wrapf(plugin.Integrity, "oci: manifest %s: the bytes are %s", u.digest, info.Version)
	}
	rt, err := u.c.rt(ctx, u.ref.Repository, true)
	if err != nil {
		return plugin.ObjectInfo{}, err
	}
	if err := remote.Put(u.c.reg.Repo(u.ref.Repository).Digest(u.digest), rawManifest{raw: raw, media: u.media},
		remote.WithTransport(rt), remote.WithContext(ctx)); err != nil {
		return plugin.ObjectInfo{}, classify("PUT manifest "+u.digest, err)
	}
	return info, nil
}

// tag points the tags index.json names at their manifests, the root's
// tag being the destination's when it has one; a tag already elsewhere
// follows the job's overwrite (veho-oci.md §12, 5).
func (u *memUpload) tag(ctx context.Context, raw []byte) error {
	idx, err := v1.ParseIndexManifest(bytes.NewReader(raw))
	if err != nil {
		return plugin.Wrapf(plugin.Permanent, "oci: index.json: %v", err)
	}
	rt, err := u.c.rt(ctx, u.ref.Repository, true)
	if err != nil {
		return err
	}
	f := &fetcher{c: u.c, rt: rt, repo: u.ref.Repository}
	for i, m := range idx.Manifests {
		tag := m.Annotations[refName]
		if i == 0 && u.ref.Tag != "" {
			tag = u.ref.Tag
		}
		if tag == "" {
			continue
		}
		cur, err := f.Tag(ctx, tag)
		switch {
		case err != nil:
			return err
		case cur != nil && cur.Digest == m.Digest:
			continue
		case cur != nil && u.overwrite == "skip":
			continue
		case cur != nil && u.overwrite != "replace":
			return plugin.Wrapf(plugin.Permanent, "oci: the tag %s:%s points to %s (overwrite: %s)", u.ref.Repository, tag, cur.Digest, cmpOr(u.overwrite, "fail"))
		}
		b, err := f.Manifest(ctx, m.Digest.String())
		if err != nil {
			if errors.Is(err, plugin.ErrNotFound) {
				return plugin.Wrapf(plugin.Permanent, "oci: index.json names %s, which the destination does not hold", m.Digest)
			}
			return err
		}
		if err := remote.Put(u.c.reg.Repo(u.ref.Repository).Tag(tag), rawManifest{raw: b, media: m.MediaType},
			remote.WithTransport(rt), remote.WithContext(ctx)); err != nil {
			return classify("PUT tag "+tag, err)
		}
	}
	return nil
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// Delete removes a blob or manifest by digest; one already gone is no
// error. A layout's own files have nothing to remove.
func (c *client) Delete(ctx context.Context, ref plugin.Ref) error {
	r, key, err := split(ref.Key)
	if err != nil {
		return err
	}
	d := oci.DigestOfKey(key)
	if d == "" {
		return nil
	}
	rt, err := c.rt(ctx, r.Repository, true)
	if err != nil {
		return err
	}
	for _, kind := range []string{"manifests", "blobs"} {
		resp, err := c.do(ctx, rt, http.MethodDelete, c.url(r.Repository, kind, d), nil, -1, nil)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusOK {
			return nil
		}
		if resp.StatusCode != http.StatusNotFound {
			return statusError("DELETE "+kind, resp.StatusCode, resp.Status)
		}
	}
	return nil
}
