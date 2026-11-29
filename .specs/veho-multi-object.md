# veho: multi-object jobs

This file specifies jobs whose source is many objects: a prefix of files or keys, and (with `veho-oci.md`, to follow) an OCI image, whose blobs and manifests are copied as objects of one job, in phases. It is part of `veho_specification.md` (FR-19). It amends `veho-job-lifecycle.md` (data model, aggregation), `veho-plugins.md` (the `Expander`, `Capabilities.Keys`), `veho-api.md` (the job's shape) and `veho-distribution-policy.md` (what a copy is).

Status: approved, 2026-11-29 (requested by the maintainer, to copy OCI images with per-blob resume and deduplication); with every transfer recording whether veho wrote its object or found it present (§2.3), so that the objects veho wrote can be listed and, later, deleted (backlog 50).

## 1. Decisions (2026-11-29)

1. **A job has objects.** Its source resolves to one or more objects; a single-object job is the case of one, through the same code.
2. **A transfer is one object to one destination.** A **destination** of the policy holds a copy when every object of the job has succeeded there. The distribution policy still counts destinations (`min_copies`, spread): it does not change.
3. **Phases order the writes.** Each object has a phase, an integer from 0. At a destination, the objects of phase *k* start only when every object of a lower phase has succeeded *at that destination*. Destinations do not wait for each other.
4. **The source decides how it expands**, through an optional `Expander` of its driver. A driver without one gives one object.
5. **Expansion pins the source.** After `resolve`, every object has its size and version, and the source is named by a pinned base (an OCI tag becomes a digest), so the set of objects never changes during the job. A retry copies the same set.
6. **No backward compatibility** (before 1.0.0): the job's API shape changes, the schema changes in place.

FR-19 (new): a job MUST be able to copy a set of objects from one source (a prefix, an image) to each destination, with the order of writes the source requires, as one unit for the distribution policy.

## 2. Plugin contract

### 2.1 Expander

```go
// Expander is optional on a source's Client.
type Expander interface {
	// Expand resolves ref into the objects to copy: ErrSingle when ref names
	// one object, ErrTooMany beyond max. Other errors are classified as Stat's.
	Expand(ctx context.Context, ref Ref, opts ExpandOptions) (Expansion, error) // opts.Max, and an OCI source's options (veho-oci.md §6.1)
}

type Expansion struct {
	Pinned string // the base of every later read: Ref{Key: Join(Pinned, item.Key)}
	Items  []Item
}

type Item struct {
	Key         string // relative to the base: a clean path, '/'-separated
	Size        int64
	Version     string // what Stat(Ref{Pinned, Key}).Version returns (SRC-1)
	Phase       int    // from 0
	ContentType string // passed to the sink's Begin (PutOptions.ContentType)
	SHA256      string // hex, when the source knows the content's digest
}
```

- **`Expand` is called only for a source path the driver recognises as a set.** For `file`, `s3`, `swift`, `sftp`, `ftp` and `nexus` (raw), that is a path ending in `/`. The driver lists everything under the prefix, recursively, every item in phase 0, with the version its `Stat` would return. For any other path, or a driver without `Expander`, the engine calls `Stat` and the job has one object with an empty key.
- **An empty expansion fails the job** (`Permanent`, "the source has no objects").
- **Reads and writes name an object by `Ref{Key: plugin.Join(base, key)}`**: the base with one `/` added if missing, then the item's key. `Ref.Container` keeps its meaning (a bucket, a Swift container, a Nexus repository), so no driver changes how it reads a key.
  - On the source, the base is `Pinned`; on a destination, the destination's `path`.
  - The destination driver applies its own key rules to the joined key.
  - A single-object job has an empty item key, so its `Ref` is `{Key: path}`, as before.
- **The process protocol carries `Expand`** as a server stream of items (a large listing must not hit the message size limit); the client stops reading past `max` (ErrTooMany). A driver without an `Expander` answers `ErrSingle`.
- **`plugin.ValidKey`** is the key check of MO-1, used by the engine on every item and by the conformance suite.

### 2.2 What a destination accepts: `Capabilities.Keys`

| `Keys` | Drivers | A multi-object job |
| :--- | :--- | :--- |
| `paths` | `file` (local disks and mounted shares: NFS, SMB, CephFS), `s3`, `swift`, `sftp`, `ftp`, `nexus` with `raw` or no format | Source and destination of any set |
| `single` | `glance`; `nexus` with `maven2`, `npm` or `pypi` (keys are coordinates); `http` (a source only, no listing) | Refused as a destination at submission (`invalid_argument`, naming the destination). `http` cannot expand a prefix; it can still serve a set whose keys come from elsewhere (an OCI layout, `veho-oci.md`) |
| `oci` | the `oci` driver (`veho-oci.md`) | Accepts only OCI items (those with a media type); any other item is refused at `resolve` (`Permanent`, naming the destination and the first such key) |

`Keys` is the driver's, except for a driver whose keys follow the endpoint's configuration: it implements the optional `Keyer` (`KeysOf(ctx, config)`, carried by the plugin protocol), as `nexus` does for its formats.

The incompatible pairs are therefore: a set to Glance or to a Maven, npm or PyPI repository; files without a media type to a registry; a prefix from `http`. Submission checks what it can (a set needs a source path ending in `/`, or a source driver whose expansion is always a set, as `oci`); `resolve` checks the rest against the actual items.

### 2.3 The content-addressed skip

An item with a `SHA256` is **skipped** at a destination, without reading the source and whatever the overwrite policy, when the destination already holds that content:
- the destination's `Stat` reports `Checksums["sha256"]` equal to the item's; or
- the destination key's last segment is the item's `SHA256` (a content-addressed name, as `blobs/sha256/<hex>`) and the sizes are equal.

Every other item follows the overwrite policy (`replace`, `skip` by size, `fail`) as today, per object.

**Every transfer records whether veho wrote its object.** A transfer that ends `SUCCEEDED` without writing (the content-addressed skip, or the overwrite policy's `skip` of an object already present) has `skipped` set to `content` or `overwrite`, and `bytes_done` zero; a transfer that wrote has `skipped` empty. So the objects veho wrote at a destination, and only those, are the transfers `SUCCEEDED` with `skipped` empty: listed by `ListTransfers` (`written=true`, §5), and the input of a later delete job that must never remove what was there before (backlog 50).

## 3. Data model (amends `veho-job-lifecycle.md` §1)

```
jobs(..., source_endpoint_id, source_path,          -- as given by the client
     source_pinned text,                            -- Expansion.Pinned, or source_path
     objects_total int, bytes_total bigint,         -- set by resolve
     ...)                                           -- source_info removed
job_objects(tenant_id, job_id, object_no int,       -- 0..objects_total-1, in expansion order
            key text, phase int, size bigint, version text,
            part_size bigint, content_type text, sha256 text,
            digest text)                            -- veho digest, set by the first verified copy
job_destinations(tenant_id, job_id, dest_no int,    -- the policy's destination index
                 endpoint_id, path, position jsonb,
                 state, phase int,                  -- the phase in progress
                 objects_succeeded int, objects_failed int, objects_cancelled int,
                 last_error jsonb)
transfers(..., dest_no int, object_no int,
          skipped text,                             -- '', 'content' or 'overwrite' (§2.3)
          ...)
UNIQUE (job_id, dest_no, object_no)                 -- replaces UNIQUE (job_id, destination_endpoint_id)
```

- **`job_destinations` replaces counting transfers.** A transfer's end updates its destination's counters, and the job's rule is evaluated over at most 32 destination rows, never over all transfers. 10 000 objects would otherwise make each end scan 10 000 rows.
- **Freezing:**
  - `job_objects` is immutable but for `digest` (set once);
  - `transfers_immutable` also freezes `dest_no` and `object_no`;
  - `job_destinations` freezes `dest_no`, `endpoint_id`, `path` and `position`.
- **Tenancy:** all new tables carry `tenant_id`, composite foreign keys to `jobs (tenant_id, id)`, and row-level security as `transfers`.
- **Transfer rows are created by `resolve`**, objects × destinations, in one transaction with the objects. Submission creates the `job_destinations` rows (they are known from the policy), and no transfer.

## 4. Engine

### 4.1 Resolve
- Calls `Expand` (or `Stat`) with a time limit (`resolve_timeout`, default 5 min).
- Validates every key (§6, MO-1). Checks the quotas (§4.5) and the destinations' `Keys` against the items (§2.2).
- Computes each object's part size as today, from its size and the destination drivers' capabilities.
- Inserts the objects and the transfers, then sets the job RUNNING.
- Errors are classified as today's `resolve`: `Transient` and `Unknown` back off; others fail the job.

### 4.2 Scheduling
- `ReplicateJob` keeps a window of transfer workflows in flight per job (`job_window`, default 64; a setting of the engine).
- It starts, for each destination still open, the next transfers of that destination's current phase.
- When every transfer of a phase at a destination has succeeded, the destination moves to the next phase. When none is left, the destination is `SUCCEEDED`.
- Destinations are served in turn, so one destination's large phase does not starve another's.
- The loop is a durable workflow: each start is a `RunWorkflow` with the transfer's deterministic ID (`transfer/<id>`), so re-running the loop after a crash starts nothing twice. The transfers in flight are counted in the database (those started and not terminal), so any that ends frees its slot at once. With nothing to start, the loop waits with `dbos.Recv` for a message each transfer workflow sends its job's workflow when it ends (`dbos.Send`, EXT-7), at most 30 s, then looks again. Waiting on the oldest handle instead held the window behind one slow object (found by AC-27, 2026-11-29). The final wait is the durable `await` poll of today.
- The tenant's queue partition and concurrency limits apply to the transfer workflows as today.

### 4.3 A destination's state
- **`SUCCEEDED`:** every object succeeded (or was skipped).
- **`FAILED`:** an object failed permanently. Its pending transfers are cancelled and no later phase starts. Objects already written stay: a prefix copy is partial at a failed destination. A phased set (an image) is unusable, since its last phase (a tag, `index.json`) is not written (MO-3).
- **`CANCELLED`:** the job was cancelled, or the rule stopped it.
- **`RUNNING`:** otherwise.

`decide` updates the counters of the transfer's destination, derives its state, and runs `policy.Evaluate` over the destinations, exactly as it does over transfers today. `copies_done` counts destinations in `SUCCEEDED`. `on_satisfied: stop` and an unsatisfiable rule cancel the open destinations' transfers. `completed_at` is set when every destination has succeeded; `settled_at` when every destination is terminal.

### 4.4 Verify, retry, cancel
- **`verify` per object:** the destination's `Stat` size equals the object's. The veho digest of its parts goes to `job_objects.digest`: the first destination sets it, the others must match. A mismatch is `Integrity`, as today.
- **Retry** (FAILED jobs): resets the failed and cancelled transfers and their destinations' counters, and reopens those destinations at the lowest phase that still has unfinished objects. The objects stay as pinned. The source must still have them, or the copy fails `SourceChanged`.
- **Cancel:** as today, over the job's transfers.

### 4.5 Quotas (the catalog, `veho-tenancy.md` §4)

| Quota | Default | Platform cap |
| :--- | ---: | ---: |
| `max_objects_per_job` | 10 000 | 100 000 |
| `max_transfers_per_job` (objects × destinations) | 50 000 | 500 000 |
| `max_object_size` | 10 GiB | 5 TiB |

They are checked at `resolve`. Beyond them the job fails `Permanent` (`quota_exceeded`, naming the quota). `max_object_size` was in the catalog's design but not built; it comes with this change.

## 5. API and CLI (amends `veho-api.md`)

**`Job`:**
- `transfers` is removed;
- **`destinations[]`** is `{endpoint, path, position, state, phase, objects {done, failed, total}, bytes_done, bytes_total, last_error}`;
- `Source` is `{endpoint, path, pinned, objects, size}` (the total size);
- `copies` and `progress` are unchanged in meaning.

**Lists:**
- **`ListTransfers`** (`GET /v1/jobs/{id}/transfers`): paged (`limit`, `cursor`), with filters `destination` (an index or endpoint name), `state` and `written` (true: `SUCCEEDED` and written by veho; false: skipped). Each transfer carries `object` (its key) and `skipped`.
- **`ListObjects`** (`GET /v1/jobs/{id}/objects`, new): paged, `{key, phase, size, version, content_type, sha256, digest}`.

**CLI:**
- `veho job submit --source <endpoint>:<prefix>/` copies a prefix;
- `veho job show` prints the destinations;
- `veho job objects <id>` and `veho job transfers <id> [--destination d] [--state s] [--written]` page through them;
- `job watch` and `job wait` are unchanged.

**Webhooks:** the payload's `destinations {succeeded, failed}` now counts `job_destinations`. Same shape, same meaning.

**Audit:** `JOB_SETTLED` gains `objects` (the count).

## 6. Threat model

| ID | Threat | Mitigation |
| :--- | :--- | :--- |
| MO-1 | **Path traversal** through keys a source returns (`../`, an absolute path, empty or `.` segments, NUL, backslashes), writing outside a destination's path | Every key is validated at `resolve` before any insert: relative, `/`-separated, no empty, `.` or `..` segment, no control character, at most 1024 bytes. The destination driver still applies its own key rules to `Join(container, key)` (`file`'s root confinement, `Confined` in the conformance suite) |
| MO-2 | **Exhaustion** by a huge listing or expansion: rows, memory, workflows | The quotas of §4.5; `resolve_timeout`; the expansion streamed from plugins; the per-job window bounding workflows in flight |
| MO-3 | **A partial set taken for a complete one** | A phased set publishes its last phase only after every earlier object at that destination. A prefix copy has no such marker: a failed destination may hold part of it. This is documented, and the job and destination are `FAILED` |
| MO-4 | **A source changing during the job** | Expansion pins it; each read checks the item's version (SRC-2), so a changed object fails `SourceChanged` instead of mixing versions |
| MO-5 | **Cross-tenant access** through the new tables | `tenant_id`, composite foreign keys and RLS on `job_objects` and `job_destinations`, as on `transfers` |
| MO-6 | **A skipped object that is not the same content** | The skip needs a `sha256` checksum the destination reports, or a content-addressed name plus equal size; anything else follows the overwrite policy |

New residual risk:
- **R-21** A content-addressed object already present on a `file` destination, corrupted on disk without a change of size, is skipped as present: `file`'s `Stat` does not hash. It is found when the object is next read and verified (an OCI registry checks the digest on push). Accepted.

## 7. Tests (written first)

| ID | Test | Kind |
| :--- | :--- | :--- |
| MO-T1 | The key validator: every MO-1 case refused; fuzzed, a kept key always joins under its container | unit, fuzz |
| MO-T2 | The scheduler: phases per destination, the window, destinations in turn; a destination failing in phase 0 never starts phase 1 while another destination proceeds | unit |
| MO-T3 | `decide` over `job_destinations`: SUCCEEDED, FAILED, `on_satisfied: stop`, spread, `completed_at` and `settled_at` | unit (policy) and integration |
| MO-T4 | A prefix of 50 files from `file` to two destinations (`file` and Garage): every object at both, digests recorded, `copies.done` 2 | integration (CI database, Garage) |
| MO-T5 | A fake expander with phases 0, 1, 2: at each destination, no write of a phase before every write of the lower one (write times recorded by the fake sink) | integration |
| MO-T6 | The content-addressed skip: an object present by checksum, and by name and size, is not read from the source (read counter) and is recorded `skipped: content`; the overwrite policy's `skip` is recorded `skipped: overwrite`; `ListTransfers written=true` lists exactly the objects written | integration |
| MO-T7 | Retry after a permanent failure of one object: only the failed transfers run again, at the right phase | integration |
| MO-T8 | Quotas: objects, transfers and object size each fail the job with `quota_exceeded` | integration |
| MO-T9 | Cancel in the middle of a phase: no later phase starts; every transfer terminal | integration |
| MO-T10 | Compatibility: a set to Glance and to a `maven2` repository refused at submission; an item without media type to an `oci`-keyed fake refused at `resolve` | integration |
| MO-T11 | `Expand` in the conformance suite: for a `paths` driver, a prefix with nested keys lists every object once, with `Stat`'s version and size; over the process protocol too | conformance |
| MO-T12 | API and CLI: the job's shape, `ListObjects`, `ListTransfers` paged and filtered; the OpenAPI regenerated | integration |
| MO-T13 | Lab, AC-27: a prefix of 200 objects from region a to b and c; a node killed in the middle; every transfer adopted or finished, both destinations complete | lab |
| MO-T14 | Lab: one AC-24 cell (A-rtt25-j0) on the new build, acceptance p50 and p99 within noise of 0.3.1's | lab |

## 8. Documentation
- **Architecture and Design:** 05 (durable execution): objects, phases, the scheduler, `job_destinations`. 07 (storage plugins): the `Expander` and `Keys`. 09: MO-1 to MO-6 and R-21.
- **Operator's Guide:** copying a prefix; reading a job's destinations, objects and transfers; the new quotas; a partial prefix at a failed destination.
- **The CLI reference:** `job objects` and `job transfers`.
- **Specs:** `veho-job-lifecycle.md` §1 and §2; `veho-plugins.md`; `veho-api.md`; `veho-tenancy.md` §4 (the quotas); `veho-threat-model.md`; `veho-acceptance-matrix.md` (AC-27); `veho_specification.md` (FR-19, this file in §10).

## 9. Order of work
1. The schema, and the `job_objects` and `job_destinations` reads and writes, with the single-object path moved onto them (every existing test passes).
2. The plugin contract: `Expander`, `Keys`, `Ref.Container`, `PutOptions.ContentType`, the process protocol, the conformance case (MO-T11).
3. The expanders of `file` and `s3`, then `swift`, `sftp`, `ftp` and `nexus` raw.
4. The scheduler and `decide` (MO-T2 to MO-T10).
5. The API, CLI and docs (MO-T12).
6. The lab (MO-T13, MO-T14), then the PR.
