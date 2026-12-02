# veho

*veho* is the Latin verb *vehō*, "I carry, I convey, I transport" (from the Proto-Indo-European root *\*weǵʰ-*, "to ride"; the same family gives *vehicle* and *vector*).

Durable, asynchronous replication of large objects (typically big files) to any number of destination storage systems, wherever they are (on premises, or in other clouds: for example an S3 bucket at one provider and another provider's object store). The destinations are controlled by `veho` nodes running in three regions that share one durable control plane; the topology of the destinations has nothing to do with the three control-plane regions.

A client submits the URL of an object that is already available to the service (for example in an S3 bucket or an OpenStack Glance repository) together with a distribution policy that names the destinations (one or more, anywhere in the distribution topology) and says when the job counts as done (for example 7 of 9 copies, or 5 copies spread over 3 regions). The node that receives the request writes the job down reliably, answers with a job ID, and the client polls that ID for progress and completion. If the node fails, another node (in the same region or in another one) resumes the job. Anything that fails is retried. Storage backends are plugins. The service is multi-tenant.

## Status

**0.7.0, a preview.** veho works end to end: six nodes in three regions accept, copy, resume and verify jobs, and the acceptance scenarios of the lab pass (node and region failures, a database failover, partitions, destination outages and refusals, corrupted parts, a changed source, cancels, quotas, the distribution policy, the audit, the secrets, and a prefix of 200 objects across regions with a node killed; `test/acceptance`, run by `test/lab/lab.sh acceptance`). The Setup Guide, the Operator's Guide and Architecture and Design are attached to each release.

New in 0.7.0:

- **Three deployment modes** (`mode`, `veho-deployment-modes.md`): `full` (three regions, the default), `single` (one node and one PostgreSQL, productive, which grows into `full` on the same database by configuration) and `development` (one node, loopback, a database marked for good by `veho migrate --development`, a banner and an hourly warning). The metric `veho_mode` and the start log say which. Setup Guide, *A single node* and *The development mode*.
- **Sign-in by password to LDAP directories** in `full` and `single` (`api.ldap`): `ldaps://` or StartTLS only, the person's entry searched by a service account and bound with the password, groups read; one answer for every refusal; an 8-hour revocable token, the person looked up again every 5 minutes (gone: the token ends; groups: updated). Entitlements of kind `ldap`, by entry or group; `veho auth login [--issuer]` and a form per directory in the Web UI.
- **Local users** in `development`: `veho localuser`, `veho bootstrap localuser`, the Web UI's Local users page and change of password, Argon2id hashes, limits per address and username.
- **`test/dev/dev.sh`**: veho in the development mode on one host with a PostgreSQL container, in one command; `test/dev/check.sh` and `test/single/check.sh` kill the node and PostgreSQL mid-copy and grow a single node into two full ones, in CI.
- **The lab** has a directory (`lab.sh ldap up`): the six nodes sign people in against it (`TestLDAPLab`).

**Before upgrading from 0.6.x:** the schema changed in place (local users, password tokens, the deployment's mark, the entitlement kinds `local` and `ldap`): start from an empty database. `mode` defaults to `full`, as before.

New in 0.6.2:

- **A fix:** a job's cancel could fail with `503` (a database deadlock) while its transfers settled; every transaction that changes a transfer's state now locks the job first (57).
- **The Web UI:** the account menu names the person (the identity provider's `name`, else `preferred_username`, else `email`) over the identity's name, and switches the theme: System, Light or Dark, remembered in the browser. The menu fits the sidebar, and the phone layout's bar no longer clips it.

New in 0.6.1:

- **A fix found by the soak of 0.6.0:** a copy, verified, was counted `FAILED` ("the workflow ended without marking the transfer") when the PostgreSQL leader died in the middle of a reply. DBOS goes to v1.10.0, which retries that error (`unexpected EOF`); housekeeping now rewinds a transfer's workflow that ends without marking it, up to 3 times, before it fails the transfer (`SYSTEM_TRANSFER_REWOUND`). A new lab campaign, `failover`, kills the leader and then the new leader while jobs copy: 20 rounds of 12 jobs passed, against a failure in round 2 before the fix.
- **0.6.0 on the lab:** the acceptance scenarios pass, and the soak (8 hours, 4,090 jobs, 63 faults) found only the failure above.

**Before upgrading from 0.6.0:** the schema changed in place (`transfers.rewinds`): start from an empty database.

New in 0.6.0:

- **Authorisation as a permission matrix** (`veho-authentication.md` §3, §4): a permission is an entity, an action and a scope (own, granted, tenant, platform); roles are sets of permissions, built in (`tenant-admin`, `operator`, `reader`, `submitter`, `integrator`, `platform-admin`) or a tenant's own (`veho role`, the Web UI's Roles page), never more than their author holds. An entitlement makes several roles available and a call acts as one (`X-Veho-Role`, `--as`), never their union. The policy grant `view` shows a policy's jobs; a submitter handles its own jobs only.
- **SPIFFE patterns and several trust domains:** an entitlement may match SPIFFE IDs by an RE2 pattern, whole, with workload-safe roles only; `api.spiffe.trust_domains` lists the node's own and the federated domains, each SVID verified against its own domain's bundle.
- **Managed access for ligo's plugin** (`ManagedAccessService`, `veho managedaccess`): an `integrator` keeps, per binding, an entitlement of a pattern with the role `submitter` and its grants on one policy; a tenant admin sees, suspends and deletes them.
- **A new Web UI look:** a sidebar shell at Stripe-dashboard craft, light and dark following the system, and the copies meter, a segment per destination, on the dashboard, the jobs and a job's page; tables become labelled rows on a phone. Operator's Guide, the Web UI.
- **A new mark, and the guides in the same look** (Source Sans 3, JetBrains Mono, the UI's palette).
- **Fixes:** a job's progress in a list was always 0%; the submit page showed the fields of both kinds of policy.

**Before upgrading from 0.5.0:** the schema changed in place: start from an empty database. The roles are renamed (`viewer` is `reader`, `admin` is `tenant-admin`) and an entitlement carries `roles`, a list; `api.spiffe.{trust_domain, x509_bundle_file, jwt_bundle_file}` becomes `api.spiffe.trust_domains[]` with `name` and the bundle files; a caller with several roles in a tenant names one (`--as`, `X-Veho-Role`).

New in 0.5.0:

- **OCI images** (`veho-plugin-oci`): copied between registries (Nexus `docker` repositories included), and to and from OCI image layouts on `file`, `s3`, `swift`, `sftp` and raw Nexus, their digests kept; a chosen subset of platforms; referrers and cosign signatures copied; blobs resumed, skipped when already there; the tag set last. Options are fields of the job's source (`--platform`, `--referrers`, `--source-format oci-layout`, `--ref-name`). Operator's Guide, copying an OCI image.
- **A fix found by the soak:** a transfer whose workflow DBOS fenced, after its node was frozen past its lease, held its job open forever; the job's workflow now ends once its transfers' workflows have, and housekeeping repairs the job.
- **The soak, run and published:** 7 h 50 min, about 3,350 jobs (prefixes included) under 60 injected faults (nodes killed, kept down or frozen, the database's primary killed, regions partitioned, destinations answering 503), every copy correct: Architecture and Design, chapter 10.

New in 0.4.0:

- **Jobs of many objects.** A source path ending in `/` copies every object under it (`file`, `s3`, `swift`, `sftp`, `ftp`, raw Nexus), each to its key under the destination's path; one transfer per object and destination, resumed, retried and adopted as one object's are. A destination succeeds when all its objects do; the policy counts destinations, as before.
- **Phases and a window.** Objects copy in phases at each destination (the base of OCI images, next), at most `engine.job_window` transfers of a job at once, refilled as any ends.
- **What veho wrote is recorded.** An object the destination already holds (by its sha256, or a content-addressed name and size) is skipped unread; every transfer says whether veho wrote its object, so `veho job transfers <id> --written` lists exactly those.
- **The API and CLI:** a job shows its destinations (state, phase, objects, bytes) instead of its transfers; `ListTransfers` is paged and filtered (destination, state, written); `ListObjects` and `veho job objects` are new.
- **Quotas** `max_objects_per_job` (10 000), `max_transfers_per_job` (50 000) and `max_object_size` (10 GiB), and `engine.resolve_timeout`.
- **Fixes:** a node cut off from the others answers `503` again when it forwards a submission (AC-6); `engine.tenant_concurrency` is documented as what it is, a tenant's limit across all the nodes.

**Before upgrading from 0.4.0:** process plugins must be rebuilt (the protocol gained the source options, inline objects, `ResumableFrom` and `ErrNoStat`); the schema changed in place: start from an empty database. **From 0.3.1**, also: clients reading a job's `transfers` must read `destinations`, and call `ListTransfers` with its new request; process plugins built against 0.3.1 must be rebuilt (the protocol gained `Expand` and `KeysOf`); a single object over 10 GiB needs `max_object_size` raised. The schema changed in place: start from an empty database.

Known limits of this version (numbers of `.specs/veho-backlog.md`):

- Administration by automation (`initial_admins`, `DeleteTenant`, locations over the API: A3b) is not implemented, managed access has no page in the Web UI, and a ligo binding end to end (AU-T18) is not tested (37).

- No upgrade path for the schema: until a first deployment it is changed in place, and a new version may need an empty database.
- The regions and zones of the topology are created with SQL (`veho.put_location`); no command manages them yet (17).
- The audit is lightweight: events go to the system log, are not tamper-evident and can be lost on a crash (32).
- The unwrap key comes from a file or a systemd credential; Vault, HSM and Shamir unseal are planned (25, 26, 31).
- Streams (`WatchJob`) and X.509-SVID callers are not forwarded and pay every round trip to the primary (47).
- A tenant runs at most `engine.tenant_concurrency` (default 4) transfers at once across the cluster, so a prefix copy moves 4 objects at a time.
- A prefix copy is partial at a failed destination: the objects copied before the failure stay (`veho job retry` copies the rest).
- The `oci` driver is tested on the lab with zot, CNCF distribution and Docker Hub (AC-28), not yet with Nexus or Harbor; it needs chunked uploads and does not mount blobs across repositories.
- The latency envelope is measured from 25 to 200 ms; 400 and 800 ms, and phase B, are still to be run; the state store's 24-hour stability over the real WAN and an eight-hour chaos soak are still to be run (3, 18, 28).
- Packaging for Rocky/Alma has no SELinux policy yet (42).
- Single sign-on by Kerberos (SPNEGO) is planned; a directory's people type their password (58).

The work agreed for later is in `.specs/veho-backlog.md`.

The design rests on DBOS Transact for Go (v1.10.0) over a PostgreSQL cluster spread across the three control-plane regions. The experiments that checked what the design assumes about DBOS are in `.specs/veho-dbos-spike.md`; they run as the regression suite `test/dbos` on every DBOS version bump.

## Verify a release

Releases are signed with the project's packaging key, [packaging/signing-key.asc](packaging/signing-key.asc), fingerprint `FB7DE97BAAFAA2A676CEE59A1B34E6A2A14CD06A`. Get the key from this repository, not from the release you are verifying.

- **The checksums file** covers every archive, package and SBOM of the release, and its signature (`.asc`) covers it:

  ```bash
  gpg --import signing-key.asc
  gpg --verify checksums.txt.asc checksums.txt
  sha256sum --check --ignore-missing checksums.txt
  ```

- **rpm packages** carry their own signature, which `rpm` and `dnf` check once the key is imported:

  ```bash
  sudo rpm --import signing-key.asc
  rpm --checksig veho_<version>_linux_amd64.rpm   # must report "digests signatures OK"
  ```

- **deb packages** carry a `debsig` origin signature. `apt` and `dpkg` do not check it on a standalone package, so verify it with `debsig-verify`, after installing its policy for the key:

  ```bash
  sudo apt-get install debsig-verify
  sudo mkdir -p /usr/share/debsig/keyrings/1B34E6A2A14CD06A /etc/debsig/policies/1B34E6A2A14CD06A
  gpg --dearmor < signing-key.asc | sudo tee /usr/share/debsig/keyrings/1B34E6A2A14CD06A/debsig.gpg > /dev/null
  sudo tee /etc/debsig/policies/1B34E6A2A14CD06A/veho.pol > /dev/null <<'POLICY'
  <?xml version="1.0"?>
  <!DOCTYPE Policy SYSTEM "https://www.debian.org/debsig/1.0/policy.dtd">
  <Policy xmlns="https://www.debian.org/debsig/1.0/">
    <Origin Name="veho" id="1B34E6A2A14CD06A" Description="veho packages"/>
    <Selection><Required Type="origin" File="debsig.gpg" id="1B34E6A2A14CD06A"/></Selection>
    <Verification MinOptional="0"><Required Type="origin" File="debsig.gpg" id="1B34E6A2A14CD06A"/></Verification>
  </Policy>
  POLICY
  debsig-verify veho_<version>_linux_amd64.deb
  ```

## Specifications

The project follows Spec-Driven Development (`AGENTS.md`): code starts from an approved specification in `.specs/`.

| File | Content |
| :--- | :--- |
| `veho_specification.md` | Conventions, requirements, decisions, invariants, open issues |
| `veho-architecture.md` | Topology, state store, components, failure model |
| `veho-job-lifecycle.md` | Data model, state machines, workflows, adoption of orphaned work, retries |
| `veho-api.md` | REST API and command line |
| `veho-plugins.md` | Storage plugin interfaces and conformance suite |
| `veho-tenancy.md` | Multitenancy and security |
| `veho-threat-model.md` | Threat model (STRIDE) and accepted residual risks |
| `veho-acceptance-matrix.md` | Observability, deployment, acceptance scenarios |
| `veho-dbos-spike.md` | The DBOS experiments |
| `veho-distribution-policy.md` | Distribution policy: destinations, M of N completion, topology spread |
| `veho-latency-envelope.md` | Supported latency and jitter, degradation, tuning |
| `veho-audit-housekeeping.md` | Audit log and housekeeping (zombies, retention, pruning) |
| `veho-store.md` | State store: database roles, schema, row-level security, migrations |
| `veho-cli.md` | The command line client (C8) |
| `veho-api-server.md` | The API server: transport, interceptors, identities, jobs (C7) |
| `veho-engine.md` | The engine: acceptance, workflows, fencing, retries, housekeeping (C6) |
| `veho-audit.md` | Lightweight audit: events to the system log and the SIEM |
| `veho-secrets.md` | Secrets: key hierarchy, envelope encryption, KEK rotation, `veho kek` |
| `veho-lab.md` | The lab: three regions in one LXD VM, emulated WAN, Patroni and etcd, Garage |
| `veho-implementation-plan.md` | The implementation chunks |
| `veho-backlog.md` | Work agreed for later |

## Testing

```bash
go test ./...                    # unit tests
test/lab/lab.sh preflight        # can this machine run the lab? (Linux, LXD 5.21+, KVM)
test/lab/lab.sh up               # three regions: etcd, Patroni, PostgreSQL 16, Garage (about 10 minutes)
test/lab/lab.sh selftest         # latency, partitions, quorum, failover, S3
test/lab/lab.sh test             # integration tests (-tags integration) against the lab
test/lab/lab.sh nodes up         # six veho nodes, two per region (lab L3)
test/lab/lab.sh nodes deploy     # build veho and the fault proxies, start the nodes
test/lab/lab.sh acceptance       # deploy, then the daytime acceptance suite (about 45 minutes)
test/lab/lab.sh reset            # back to the empty baseline in about a minute
```

The integration tests read their databases and S3 endpoints from `VEHO_TEST_*` variables (`test/lab/lab.sh env`) and skip when they are unset. See `.specs/veho-lab.md`.

## Building

```bash
make help       # every target
make lint       # gofmt, go vet and golangci-lint (the version CI runs)
make            # lint, then build for the default platform (needs goreleaser)
go test ./...   # the tests
make secrets    # gitleaks and TruffleHog, before every commit (needs docker or podman)
make snapshot   # all platforms; signed when GPG_FINGERPRINT and GPG_KEY_FILE are set (see .specs/veho-acceptance-matrix.md §7)
make vuln       # govulncheck, before every commit
```

## Layout

```
cmd/veho/   the command line
internal/      private code
pkg/           public code (build metadata, later the plugin API)
.specs/        specifications
test/          test tooling: invariants, lab, the DBOS spike
packaging/     post-install script, service unit, public packaging key
docs/          the guides (to be written)
```

## License

MIT; see `LICENSE`.
