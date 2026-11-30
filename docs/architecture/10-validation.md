# Validation

## Tests

| Level | What | Where |
| :------------------ | :-------------------------------------------------------------- | :---------------------- |
| Unit | The policy's validation and verdict (with fuzzing), retries and back-off, the configuration, the client's request building, the error mapping | `go test ./...` |
| Integration | Against a real PostgreSQL cluster and S3 service: row-level security, the engine's workflows, adoption, failover mid-transfer, the API over gRPC and REST, the secrets, the command line | The lab, `test/lab/lab.sh test` |
| Plugin conformance | The driver contract, on `file` and on S3 (Garage), compiled in and as process plugins | The lab |
| DBOS regression | Every behaviour of DBOS veho relies on (transactional enqueue, resuming a dead executor's workflows, replay, partitioned queues, failover), re-run on every DBOS upgrade | `test/dbos` |
| Acceptance | The failure scenarios of the previous chapters, against six real nodes | The lab, `test/lab/lab.sh acceptance` |

## The lab

The lab is a disposable environment on one machine: an LXD virtual machine holding three "regions", each its own network, with the WAN between them emulated by the kernel's traffic control (one-way latency per pair of regions, jitter, loss) and partitions by firewall rules. Each region runs a PostgreSQL member under Patroni with an etcd member, an S3 service (Garage), a fault-injecting proxy in front of it (S3 errors, corrupted parts, delays), and two veho nodes under the shipped systemd unit. The WAN profile used for the scenarios reproduces the measured inter-region latencies (about 19 ms round trip between the farthest regions).

## Acceptance scenarios

The daytime scenarios, all against the six nodes over the emulated WAN:

| Scenario | Result |
| :---------------------------------------------- | :---------------------------------------------- |
| 1 GiB replicated from region A to B and C | Passes: digests equal, progress never goes down |
| `kill -9` of the executor mid-transfer | Passes: adopted 65 s after the kill, resumed from the last recorded part |
| The accepting node killed right after `202` | Passes |
| Both nodes of a region stopped mid-transfer | Passes (it found that a clean stop cancelled the node's work: fixed) |
| The primary's host killed mid-transfer | Passes: a new primary in 27 to 41 s, every part recorded once. It found that a job could finalize while its transfer still ran, when DBOS could not read the transfer's status during the failover (fixed) |
| A region partitioned | Passes: submissions there answer `unavailable`, the other regions take the work over. It found three bugs, fixed: a submission in the partitioned region hung; new connections waited two minutes for the unreachable member; the housekeeping lock outlived its partitioned holder |
| An executor frozen past its lease, then resumed | Passes: one correct object |
| A destination answering 503 for 3 minutes | Passes: completed after the outage |
| A destination answering 403 | Passes: `Permanent`, fail fast, retry after the fix |
| A part corrupted in flight | Passes: refused, rewritten, correct |
| The source overwritten mid-copy | Passes: never a mix of versions |
| A region's source down after one copy | Passes: the other copy completes when it returns |
| The same idempotency key on two nodes | Passes: one job |
| A rolling upgrade, compatible and incompatible, with transfers in flight | Passes: the old version's work stays with old nodes (an upgraded owner hands it back), the new version runs the new jobs, nothing is stranded |
| A tenant at its quota | Passes: `quota_exceeded`, running jobs unaffected |
| A cancel mid-transfer | Passes: no object, no upload left |
| Nine destinations, `min_copies` and spread | Passes |
| Audit events in each node's journal | Passes |
| No plaintext secret or unwrap key in a database dump | Passes |
| A prefix of 200 objects from region A to B and C, an executor killed mid-job | Passes: its transfers adopted, every object at both destinations, no part recorded twice |
| Ubuntu 26.04 (linux/amd64) from Docker Hub to zot, signed there with cosign, to CNCF distribution in another region, to Garage as an OCI layout and back | Passes: the image runs from zot with podman, the digest is the same everywhere, the signature verifies in distribution (no Referrers API: the fallback tag) and after the round trip |

## The soak

Fifty workers submit jobs without pause for hours, each to two of the nine destinations, one job in five a prefix of 20 objects, every copy checked against its source's SHA-256; a fault is injected every 2 to 10 minutes. The soak of 30 November 2026 (0.4.0 and its fix) ran 7 h 50 min in two runs, about 3,350 jobs (about 2,700 single objects and 650 prefixes) and their 30,000 transfers:

| Fault injected | Times |
| :--- | ---: |
| A node killed (`kill -9`), restarted at once by systemd | 8 |
| A node killed and kept down for 5 minutes | 9 |
| A node frozen (`SIGSTOP`) past its lease, then resumed | 11 |
| The database's primary killed, down for a minute: a new primary elected each time | 16 |
| A region cut from the others for 2 minutes | 7 |
| A region's destinations answering `503` for 5 minutes | 9 |

Every job settled and every copy matched its source. The first run found one bug, fixed before the second: a transfer whose workflow DBOS fenced after its node was frozen held its job open forever; the job's workflow now ends when its transfers' workflows have, and housekeeping repairs the job (0.5.0).

Planned, as overnight campaigns: the state store's stability over the emulated WAN for 24 hours; a sweep of latencies and jitter; 10 GiB objects and a 30-minute outage.
