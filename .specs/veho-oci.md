# veho: the OCI driver

This file specifies the `oci` driver: OCI images and artifacts copied between registries, and between registries and object storage or files, as OCI image layouts. It is part of `veho_specification.md` (backlog 49); it builds on multi-object jobs (`veho-multi-object.md`: the `Expander`, phases, `Keys: oci`, the content-addressed skip), the driver contract (`veho-plugins.md`), the source rules (`veho-sources.md`) and the plugin distribution (`veho-plugin-distribution.md`). It follows the `nexus` driver (`veho-nexus.md`), whose patterns it reuses.

Status: approved, 2026-11-29, with the decisions of §11 (decisions 6 to 8). All the steps of §10 done; OCI-T1 to OCI-T9 pass, OCI-T8 (AC-28) on the lab since 2026-11-30: Ubuntu 26.04 from Docker Hub to zot and run from there with podman, signed with cosign 3 (a referrer), copied to distribution (the fallback tag) and verified there, to Garage as a layout and back with the same digest. Nexus `docker` repositories (§4.4) not yet in the lab.

## 1. Decisions (2026-11-29, the maintainer)

1. **Registries and object storage.** Registry to registry; registry to an OCI image layout on any `paths` destination (`file`, including mounted shares, `s3`, `swift`, `sftp`, raw Nexus) and back.
2. **Chosen platforms.** A multi-platform image can be copied whole (its digest kept) or as a subset of its platforms (a new index, so a new digest).
3. **Referrers copied** (signatures, SBOMs, attestations: OCI 1.1 manifests whose `subject` is a copied manifest).
4. **go-containerregistry** (`github.com/google/go-containerregistry`, v0.22.1, released 2026-09-04) for names, manifests, the registry's authentication and the referrers; the blob uploads are veho's own, over its transport (§4.2).
5. **Multi-object jobs first** (done): an image is a set of objects, one transfer per blob and manifest, so blobs resume, run in parallel, and are skipped when already present.
6. **cosign's classic signatures copied** with the referrers: the tags `sha256-<hex>.sig`, `.att` and `.sbom` of every copied manifest, so that `cosign verify` works at the destination for images signed with cosign 2's defaults.
7. **R-22 accepted**: a large blob written to a layout is not checked against its digest by veho (§5).
8. **The options are fields of the job's source, not of its path** (§3.1): the plugin contract changes before 1.0.0 rather than carry a path syntax as debt. `Expand` takes options (§6.1), and the plugin protocol carries them.

## 2. Endpoint

```json
{"url": "https://registry.example", "ca_cert": "-----BEGIN CERTIFICATE-----...", "token_realms": ["https://auth.registry.example/token"]}
```

- `url`: the registry's base URL; `https`, unless the driver's `plaintext` setting allows `http` (the lab). One endpoint is one registry; the repository is in the path.
- `token_realms`: the token services the registry may send the client to (`WWW-Authenticate: Bearer realm=...`), by URL prefix. A realm not listed is refused (`Permanent`), so a registry cannot send the credentials elsewhere (OCI-2). Empty: the registry's own host only.
- **Credentials:** `username` and `password` (Basic, exchanged for a token as the registry asks), or `token` (a bearer or identity token). None: anonymous, as public registries allow for pulls.
- **Settings**, in `drivers[].settings`: `allow_cidrs`, `plaintext` (default `false`), `proxy` (as `s3`, `veho-proxy.md`). Every connection goes through the dial guard (SRC-3), redirects included (§3.3).
- **Capabilities:** `Source`, `Sink`, `RangeRead`, `ResumableUpload`, no `ParallelParts` (a registry's upload session takes chunks in order), `Keys: oci`, `NativeChecksum: [sha256]`.

## 3. Source

### 3.1 The source path and options

- **Path:** `<repository>(:<tag>|@sha256:<hex>)`, as `library/nginx:1.27` or `team/app@sha256:9f…`, in the distribution spec's grammar (go-containerregistry's `name` package, strict).
- **Options**, fields of the job's source (API `ObjectRef.oci`, an `OCIOptions` message; CLI `veho job submit --platform linux/amd64 --platform linux/arm64 --referrers none`):
  - `platforms`: `<os>/<arch>[/<variant>]`, the platforms kept from an index; empty, the whole image. A single-platform image ignores it, unless its platform is not listed (`Permanent`).
  - `referrers`: `all` (the default) or `none`: the referrers and cosign's tag-scheme artifacts of every copied manifest (§3.2), or nothing but the image.
  - `ref_name`: for a layout source only (§4.3), the `org.opencontainers.image.ref.name` of the manifest to copy from its `index.json`.
- The options are recorded with the job, immutable as its path (`jobs.source_options`), validated at submission against the source driver (`oci`, or the `oci-layout` format), and part of the idempotency hash.

### 3.2 Expansion (`Expand`)

1. **Pin:** a tag is resolved to its manifest's digest (`HEAD`, else `GET`), once. `Pinned` is the driver's own handle, opaque to clients: the repository, the root's digest, the tag, and the options the reads need (the platforms, from which the rebuilt index is made again), so every later read uses the digest.
2. **Walk** the graph from the root:
   - an index's manifests (only the chosen platforms, with `platforms`);
   - an image manifest's config and layers;
   - each copied manifest's referrers (the Referrers API, else the fallback tag `sha256-<hex>`), and theirs, at most 3 levels deep and 64 per subject;
   - each copied manifest's cosign artifacts: the tags `sha256-<hex>.sig`, `.att` and `.sbom`, when they exist, and the blobs they name.
3. **Items:** one per distinct digest, keyed `blobs/sha256/<hex>`, with its size, `ContentType` (the descriptor's media type), `SHA256` (the digest) and `Version` (the digest: content-addressed, it never changes). Then:
   - `oci-layout` (`{"imageLayoutVersion":"1.0.0"}`, phase 0), so that a `paths` destination holds a valid layout;
   - `index.json`, in the last phase: an index of the root, annotated `org.opencontainers.image.ref.name` with the tag, if any, then of each cosign artifact, annotated with its tag (`sha256-<hex>.sig`).
4. **Phases:** blobs (configs, layers) 0; a manifest one more than the highest of its children; a referrer or a cosign artifact one more than its subject and its own children; `index.json` one more than every other item. A destination becomes usable (its tag set, its `index.json` written) only when every other object is there (MO-3).
5. **A subset of platforms:** the index is rebuilt with the chosen manifests only, in the source's order, the other fields and annotations kept. Its bytes are deterministic (the same JSON encoding every time), so its digest is the same at every expansion and every read. The original index's own referrers sign a different digest and are not copied; each platform manifest's are.
6. **Limits:** a manifest at most 4 MiB (the distribution spec's limit); every item counts against `max_objects_per_job`. Schema 1 manifests are refused (`Permanent`); Docker schema 2 manifests and manifest lists are copied as they are. Non-distributable layers (`urls`, the foreign layers of Windows images) are not copied: they are referenced as they are, as `crane copy` does.

### 3.3 Reads

- **A blob:** `GET /v2/<repo>/blobs/<digest>` with `Range: bytes=off-end`. A registry that ignores the range (`200`) is read from the start, with the bytes before `off` discarded. A redirect is followed (registries send blobs from their storage) only for these blob `GET`s, without credentials, and through the dial guard.
- **A manifest:** `GET /v2/<repo>/manifests/<digest>`, its bytes checked against the digest before a range of them is returned.
- **The synthetic objects** (the rebuilt index, `oci-layout`, `index.json`) are rebuilt from `Pinned` and the manifests they derive from, and checked against their recorded digest.
- `ifVersion` is the digest: content-addressed, a changed source is a missing digest (`ErrNotFound`, then `SourceChanged`).
- `429` and `503` are `Transient`, waiting at least `Retry-After`.

## 4. Destination

### 4.1 The destination path

- `<repository>[:<tag>]`. Without a tag, the source's tag, if it had one; a source pinned by digest and a destination without a tag push by digest only (`index.json` is then accepted and discarded).
- The key of every object is `blobs/sha256/<hex>`, `oci-layout` or `index.json` (`Keys: oci`); anything else is refused at `resolve` (`veho-multi-object.md` §2.2).

### 4.2 Writes

- **A blob** (a media type that is not a manifest's): a chunked upload. `Begin` is `POST /v2/<repo>/blobs/uploads/`. Each part is a `PATCH` of the session URL with `Content-Range`, in order. `Commit` is `PUT <session>?digest=sha256:<hex>`; the registry checks the digest (a mismatch is `Integrity`).
  - `Token` holds the session URL and the offset committed. `Resume` asks the session for its offset (`GET`, the `Range` header); a session the registry dropped is `ResumeInvalid`, so the upload begins again.
  - Before `Begin`, a cross-repository mount (`POST ...?mount=<digest>&from=<repo>`) is tried when the source is on the same registry.
- **A manifest:** held in memory (at most 4 MiB), checked against its digest, then `PUT /v2/<repo>/manifests/<digest>`. A manifest with a `subject`, on a registry without the Referrers API (no `OCI-Subject` header), also updates the fallback tag, as go-containerregistry's writer does.
- **`index.json`:** each manifest named in it with a `ref.name` is tagged with it (`PUT /v2/<repo>/manifests/<tag>`, its bytes, fetched from the destination by digest): the image's tag, then the cosign artifacts' tags.
- **`oci-layout`:** accepted and discarded.
- **`Stat`:** `HEAD` of the blob or manifest: the size, and `Checksums["sha256"]` the digest, so an object already in the destination is skipped unread (`skipped: content`). For `index.json`: the `index.json` the tags' current targets would give, so tags already pointing where the copy would put them are skipped, and any tag pointing elsewhere (the image's, or a cosign `.sig` tag the destination already has, with its own signatures) makes it an existing object, under the job's `overwrite` (default `fail`: veho moves no tag unless told to).
- `Delete`: blobs and manifests by digest (`DELETE`), where the registry allows it; the tag of `index.json` is removed. Used by `Abort` only for an upload session (`DELETE` of the session).

### 4.3 To and from an OCI layout

- **Registry to layout:** the items are a valid OCI image layout under the destination's path (`blobs/sha256/…`, `oci-layout`, `index.json`), on any `paths` destination. A layout holds one image: a second copy into the same path replaces its `index.json` (with `overwrite: replace`; the default `fail` refuses it, the blobs already there are skipped).
- **Layout to registry, or layout to layout with chosen platforms:** the job's source gains `format: "oci-layout"` (API: `ObjectRef.format`; CLI: `veho job submit --source-format oci-layout`). The engine then expands the source itself, with the graph code shared with the driver (`pkg/oci`): it reads the layout's `index.json` and manifests through the source driver's `ReadRange`, at most 4 MiB each, and gives the same items as §3.2 with the same options (§3.1). The layout's `index.json` must name one image manifest or index, or the one with the `ref_name` given; its cosign artifacts are its entries whose `ref.name` is `sha256-<hex>.sig`, `.att` or `.sbom` of a copied digest. Layouts made by other tools (`skopeo`, `docker buildx --output type=oci`, `oras`) are read.
- **Layout to layout** without chosen platforms needs no format: it is a prefix copy.

### 4.4 Compatibility: where an image can go

An image is a set of objects keyed `blobs/sha256/<hex>`, `oci-layout` and `index.json` (§3.2), so it can go wherever a set can (`veho-multi-object.md` §2.2), in one of two forms: **natively**, into a registry, which keeps the manifests and tags; or **as an OCI image layout**, plain files under a path, which a registry or a tool can read back.

| Destination | Endpoint | Form | Status |
| :--- | :--- | :--- | :--- |
| A registry: distribution, zot, Harbor, GitLab, GHCR, ECR, ACR, Artifactory | `oci` | native | built (lab: zot, distribution) |
| **Nexus, `docker` hosted repository** | `oci`, its URL the repository's registry address (a connector port, or the path-based route of Nexus 3.71 and later) | native: Nexus implements the registry API | planned in the lab; Nexus has no Referrers API, so referrers use the fallback tags |
| Nexus, `raw` hosted repository (or no format) | `nexus` | layout | built |
| Nexus, `maven2`, `npm`, `pypi` | `nexus` | none: keys are coordinates, one object each | refused at submission |
| `file` (disks, NFS, SMB, CephFS), `s3`, `swift`, `sftp` | the driver | layout | built (`file`, `s3`) |
| Glance | `glance` | none: one object per image | refused at submission |
| `ftp`, `http` | — | none: no destination | refused at submission |

| Source | Endpoint | How it is read | Status |
| :--- | :--- | :--- | :--- |
| A registry, Nexus `docker` included | `oci` | its graph, by the registry API (§3.2) | built |
| A layout on `file`, `s3`, `swift`, `sftp`, `ftp`, raw Nexus | the driver, with `format: oci-layout` | its `index.json` and manifests, by range (§4.3) | built |
| A layout on `http` | — | it would only need `Stat` and ranges by key | not built: `http`'s keys are single objects |

A copy from any source to any destination of the first table works; a layout copied to a layout without chosen platforms needs no format (a prefix copy). The `nexus` driver never takes `format: docker`: a Docker repository is a registry, served by `oci`.

## 5. Threat model

| ID | Threat | Mitigation |
| :--- | :--- | :--- |
| OCI-1 | **SSRF** through the registry's URL, a token realm or a redirect | `https` only (unless `plaintext`); the dial guard on every connection, the redirected ones included; realms only from `token_realms` |
| OCI-2 | **Credentials sent elsewhere** | A round-tripper next to the connection: the `Authorization` header only to the registry's host and the listed realms; dropped on every redirect |
| OCI-3 | **A tampered blob or manifest** | A destination registry checks every digest at commit; manifests and synthetic objects are checked against their digest before they are read out; a layout destination's residual risk is R-22 |
| OCI-4 | **A crafted graph**: huge manifests, cycles, a referrer flood, keys outside the layout | Manifests at most 4 MiB; a walk that keeps the digests it has seen (no cycle); referrers at most 3 deep and 64 per subject; every item counted against the quotas; keys made by the driver from digests only (`blobs/sha256/<64 hex>`) |
| OCI-5 | **A tag moved without consent** | The tag is written last (`index.json`), only once every object is there, and an existing tag pointing elsewhere is an overwrite, refused by default |
| OCI-6 | **A layout source on a tenant's storage** naming blobs outside its directory | The layout's descriptors give digests, never paths: the keys are built from them |

New residual risk:
- **R-22** A blob copied from a registry to a layout on `file` or `s3` is not checked against its digest when it is larger than one part: the engine hashes parts, not whole objects, and those destinations do not hash. A blob of one part is checked (its part's SHA-256 is the digest). It is caught when the layout is pushed to a registry, or read with a tool that checks digests. Accepted (decision 7).

## 6. Contract, API and packaging

### 6.1 The plugin contract (amends `veho-multi-object.md` §2.1)

- `Expand(ctx, ref, opts ExpandOptions) (Expansion, error)`, with `ExpandOptions{Max int; Platforms []string; Referrers string; RefName string}`: `Max` as the old argument; the others only for a driver of `Keys: oci`, refused (`Permanent`) by the others when set, so a client cannot believe an option was applied.
- The process protocol's `ExpandRequest` gains `platforms`, `referrers` and `ref_name`. Every path-keyed driver and the conformance suite move to the new signature; no backward compatibility (pre-1.0).
- The engine passes the job's `source_options`; the `oci-layout` format uses the same options in `pkg/oci`.

### 6.2 API

- `ObjectRef` gains `format` (`""` or `oci-layout`) and `oci` (`OCIOptions{platforms, referrers, ref_name}`); the job's view shows them under `source`. Options given for a source that is neither an `oci` endpoint nor `format: oci-layout` are refused (`invalid_request`).

### 6.3 Packaging

- A plugin, `veho-plugin-oci` (`cmd/veho-plugin-oci`), built, signed and packaged as `veho-plugin-nexus` (`.goreleaser.yaml`: the build, its manifest signed by `tools/plugin-manifest`, the archive, the `deb`/`rpm`).
- The graph code (parsing, walking, phases, the rebuilt index, `index.json`) is `pkg/oci`, shared by the driver and the engine (§4.3). It uses go-containerregistry's `pkg/v1` types and `pkg/name`. The plugin also uses `pkg/v1/remote` and `pkg/v1/remote/transport`, which bring `github.com/docker/cli` through `pkg/authn`; `govulncheck` must pass with them. The engine links `pkg/oci` only, not `remote`.

## 7. Lab

- `lab.sh oci up|down`, optional as Nexus: two registries, **zot** in region a (the Referrers API) and **CNCF distribution** v3 in region c (no Referrers API: the fallback tags). Each is a pinned release binary checked by its SHA-256 (`fetch`), with a certificate of the lab CA, and a user `veho`.
- **cosign** (a pinned release) on the host, for signing and verifying with a key pair (no Fulcio, no Rekor: offline).
- The test images are built by the test with go-containerregistry (random layers, two platforms), never pulled from the Internet.

## 8. Tests (written first)

| ID | Test | Kind |
| :--- | :--- | :--- |
| OCI-T1 | Path and options: every form of §3.1, the refusals (a bad reference, an unknown platform, options on a source that takes none, a schema 1 manifest); the path parser fuzzed | unit, fuzz |
| OCI-T2 | The graph: phases, the dedup of shared layers, referrers depth and count limits, the rebuilt index's bytes and digest stable across runs, `index.json` | unit |
| OCI-T3 | The driver against go-containerregistry's `pkg/registry`: the conformance suite's source and sink cases where they apply; a ranged blob read; a chunked upload resumed from its token in another process; a dropped session gives `ResumeInvalid`; `Stat` gives the digest | integration |
| OCI-T4 | Engine, registry to registry (`pkg/registry`): a two-platform image with a referrer, whole (the digest kept, by `crane digest`) and as a subset (one platform; its referrers kept, the index's not); a second copy skips every blob (`skipped: content`, the source's blob reads counted: none) | integration |
| OCI-T5 | Engine, registry to a layout on `file` and Garage, then `format: oci-layout` from there back to another registry: the same digests | integration |
| OCI-T6 | Credentials: sent to the registry and a listed realm only; an unlisted realm refused; dropped on a blob redirect to another host; a redirect to a private address refused by the guard | integration |
| OCI-T7 | The tag: written last (a failure in a lower phase leaves the destination untagged); a tag pointing elsewhere refused with `overwrite: fail`, moved with `replace` | integration |
| OCI-T9 | The contract: `ExpandOptions` over the process protocol; a `paths` driver refuses OCI options | unit |
| OCI-T8 | Lab: a signed two-platform image from zot (region a) to distribution (region c), to Garage as a layout and back to zot; `cosign verify` passes at each registry; distribution's fallback tags written | lab |

## 9. Documentation

- **Architecture and Design:** 07, the driver and its table row; 09, OCI-1 to OCI-6 and R-22.
- **Operator's Guide:** copying an image (whole, a subset of platforms, with or without referrers); to and from a layout; the tag rules; registries' rate limits.
- **Setup Guide:** installing `veho-plugin-oci`; the endpoint; `token_realms`.
- **Specs:** `veho-api.md` (`ObjectRef.format`, `ObjectRef.oci`), `veho-cli.md` (`--source-format`, `--platform`, `--referrers`), `veho-multi-object.md` §2.1 (`ExpandOptions`), `veho-plugins.md` (the driver's row), `veho-threat-model.md`, `veho-acceptance-matrix.md` (AC-28, OCI-T8), `veho_specification.md` (§10).

## 10. Order of work

1. The contract: `ExpandOptions` in `pkg/plugin`, the protocol, every expander and the conformance suite (OCI-T9); `ObjectRef.format` and `oci` in the API, the CLI and `jobs.source_format`, `jobs.source_options` (edited in place).
2. `pkg/oci`: parsing and the graph (OCI-T1, OCI-T2, the fuzzer).
3. The driver's source, then its sink, against `pkg/registry` (OCI-T3, OCI-T6, OCI-T7).
4. The plugin binary and its packaging.
5. The engine's `oci-layout` format (OCI-T4, OCI-T5).
6. The lab registries and cosign (OCI-T8).
7. Documentation; the PR.

## 11. Decisions taken (2026-11-29)

The draft's three open questions: cosign's classic signatures are copied (decision 6); R-22 is accepted (decision 7); the options are fields of the job's source, with the contract changed (decision 8).

## 12. Changes during implementation (2026-11-29)

1. **Synthetic objects are inline items.** The rebuilt index of a platform subset, `index.json` and `oci-layout` are made once, at expansion, and carried in the item itself: `Item.Data` (at most 1 MiB an item, within gRPC's message size, and 16 MiB a job), recorded in `job_objects.data` and read by the engine from there instead of from the source (the plugin protocol's `ExpandItem` carries `data`). Rebuilding them at each read, as §3.2 and §3.3 said, would re-walk the registry: a signature added between the expansion and the read would change `index.json`, so its digest. Frozen with the job, they cannot change (MO-4); `Pinned` is then only `<repository>@sha256:<root>`, and the layout format of §4.3 uses the same mechanism.
2. **`index.json` also lists the referrers** (without `ref.name`), so that a layout holds them and a layout source finds them: a layout has no Referrers API, and a manifest whose `subject` is a copied manifest is a referrer wherever it is listed. The destination tags only the entries with a `ref.name`.
3. **`platforms` on a single-platform image is ignored**, not checked: its platform is in its config blob, which the walk does not read (§3.1 said refused when not listed).
4. **A reference with a tag and a digest is refused** (`repo:tag@sha256:…`): go-containerregistry's parser drops the tag. Its parser also takes `..` as a repository component, so the components are checked against the distribution spec's grammar. Both found by `FuzzParseReference`.
5. **`PutOptions` gains `PartSize` and `Overwrite`.** An upload session takes its chunks at offsets: a resumed upload computes a part's offset from the part size, and a part the registry already holds (written before a crash, not yet recorded) is skipped rather than appended twice. A tag is met only at `Commit` of `index.json`: there the driver applies the job's `overwrite` (`fail`: a tag pointing elsewhere is refused; `skip`: left as it is; `replace`: moved), and a tag already pointing where the copy would put it is no change. `Stat` of `index.json` on a registry is therefore always `ErrNotFound` (§4.2 said it computed the tags' targets, which it cannot know before the item's data).
6. **`Capabilities.ResumableFrom`**: an object smaller than it is copied in one step (`Begin`, the parts and `Commit` together, as for a driver without `ResumableUpload`). The oci driver holds a manifest, `index.json` and `oci-layout` in memory until `Commit`, which a separate step would lose; it sets it just above the 4 MiB manifest limit, so its small blobs go in one step too and its large blobs stay resumable.
7. **`plugin.ErrNoStat`**: a registry keeps no object under `index.json` (its `Commit` tags) or `oci-layout` (discarded). Its `Stat` of them is `ErrNoStat`, carried by the plugin protocol: absent before the copy, and, after it, a successful `Commit` is the verification (`verify` checks no size; the digest of the parts is still recorded).
8. **A layout's referrers** are found by the `subject` of any manifest or index its `index.json` lists, whatever its media type (Docker schema 2 manifests carry one too).
