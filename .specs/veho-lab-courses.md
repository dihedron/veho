# veho: the lab built by sidereal courses

**Status:** proposed 2026-12-22, for review. Requirements: `veho-lab.md` §2 to §6 (the lab and `lab.sh`), AGENTS.md rules 10, 14 and 15. References: sidereal's own lab, which made the same move (sidereal `.specs/sidereal-lab.md` §3, `test/lab/*.star`); the LXD plugin (sidereal `.specs/sidereal-lxd-plugin.md`); the sidereal engine (sidereal `.specs/sidereal-core-engine.md`).

## 1. Purpose and scope

Today `lab.sh` builds the lab with `lxc` commands and shell run in the containers through `lxc exec`. This spec moves the whole build into sidereal courses. A course says what the lab is. It applies only the differences and shows them as diffs. A second `up` changes nothing.

The lab has three layers, and the courses cover all three:

1. **The host's LXD:** the storage pool, the network, the project and the VM `lxd`. Courses use the LXD plugin on the local socket.
2. **The inner LXD, in the VM:** the region bridges, the containers, their proxy devices. Courses use the LXD plugin over HTTPS, with a client certificate the VM's LXD trusts and its pinned server certificate.
3. **The servers, in the containers:** etcd, Patroni and PostgreSQL, Garage, the veho nodes and the add-ons. Courses log in over SSH as `deploy`, through the VM as a jump host, and use sidereal's operations (`pkg.package`, `file.*`, `service.*`, `cmd.*`).

The lab is also a test of sidereal. Where a step needs something sidereal or the plugin lacks, sidereal or the plugin gets it, rather than a workaround in the course. The engine changes this rebuild brought are in §7.

**Stays in shell, unchanged:** `lab.sh` as the interface (`veho-lab.md` §6: the same commands, with the same results), and every runtime action: `wan set|partition|heal`, `fault`, `node kill|pause|resume|start|stop`, `db kill|start|profile`, `psql`, `patronictl`, `etcdctl`, `garage`, `campaign`, `selftest`, `env`, `test`, `acceptance`, `status`, `ssh` and `logs`. They act on a lab that exists, often to break it on purpose. A course would add nothing to them.

**Stays in shell, for a reason:** courses see no randomness (sidereal spec §3). The PKI, the passwords, the Garage keys, the SSH key and the client certificate for the inner LXD are made by `lab.sh` into `.state`, as today. Courses read them as `secret("file:...")`. Building veho binaries (`go build`) is also `lab.sh`'s job: a course installs what is built.

## 2. Decisions

| Decision | Choice | Why |
| --- | --- | --- |
| Tool | sidereal 0.3.0 or later and its LXD plugin 0.1.2 or later, pinned by hash in `test/lab/sidereal.lock` | 0.3.0 has the jump through a runtime host, secret templates, `file.unpack host_src`, `cmd.ensure` environments and `http` with a private CA and basic authentication (§7) |
| Where the courses live | `test/lab/` is the project (`sidereal.yaml`, `sidereal.lock`); the courses are in `test/lab/courses/`, the static text they render in `test/lab/templates/` | Next to `lab.sh`; `.state` is a project directory, so `secret("file:.state/...")` and `local.write` reach it |
| Settings | `lab.sh` passes those of `lab.env` as parameters (`-p project=... -p subnet=...`); `courses/settings.star` declares them with the same defaults | `lab.env` and `lab.local.env` stay the only place to change the lab |
| Tag of the outer layer | `owner = "user.veho-lab"` on the local endpoint: the plugin sets it to `yes` on what it creates, and refuses to change or delete what lacks it | The same key as today: a lab that `lab.sh` built is the courses' lab |
| Tag of the inner layer | None: the inner endpoint has no `owner` | The inner LXD belongs entirely to the lab VM, and its untagged default profile and storage pool come from the preseed |
| The inner LXD | `core.https_address` on the VM's lab address, port `LAB_INNER_LXD_PORT` (8400: the nodes' APIs are published from 8441). A course pushes the client certificate and trusts it, then reads the server certificate into `.state/inner-server.crt` | The plugin talks to a remote LXD over HTTPS only. The one imperative step is the bootstrap: the preseed and the trust |
| Images of the containers | `image = LAB_IMAGE` on `lxd.instance`, pulled by the inner LXD itself, which caches it | The hang `inner_image` avoided was in the `lxc` client, not in the server |
| SSH to the containers | Each container's cloud-init adds the user `deploy` with the lab key and sudo. Host keys are read through LXD (`lxd.file_get` of `/etc/ssh/ssh_host_ed25519_key.pub`). The VM is a runtime `host()` and the containers' `jump` | No `known_hosts` to trust on first use; the engine owns SSH |
| Downloads | etcd: `file.download` on the container, its SHA-256 from the release's `SHA256SUMS` through `http.get`, then `file.unpack host_src`. Garage: `file.download` with `LAB_GARAGE_SHA256`. The PGDG key: checked against `LAB_PGDG_KEY_FINGERPRINT` before apt trusts it | The same verification as `fetch.sh` |
| Secrets in files | Patroni's YAML, Garage's TOML: `file.content(secret_data = template.render(..., password = secret("file:...")))` | The rendered text is a secret: redacted from events and logs |
| Garage keys | `lab.sh` generates the key id (`GK` and 24 hex digits) and its secret (64 hex digits); the course loads them with `garage key import` | A course cannot make random values, and `garage key create` prints the secret |
| Order of the start | Patroni's bootstrap on db-b first, wait for its leader, then the others, wait for two streaming quorum standbys | As today (`veho-lab.md` §4) |
| Waits | `wait_for` and `retry` with deadlines | In the open, with the same timeouts as `lab.sh` |
| Baseline | A snapshot `baseline` of each inner container, taken stopped through the inner endpoint, instead of a snapshot of the lab VM. `reset` restores the containers that have one and removes the others (the veho nodes, the add-ons) and the networks the add-ons made; the VM keeps running | In a `dir` pool, LXD copies the VM's whole disk on a snapshot and again on a restore, not sparse: 80 GiB each, about 8 GiB a minute, which `/data` cannot hold twice. The containers' snapshots take a few GiB inside the VM, and a reset no longer reboots it |
| Pool on the host | `LAB_STORAGE_SOURCE` (new, empty by default: LXD's own place) names the pool's directory; on this host a dataset of the ZFS pool of `/data` (`LAB_STORAGE_DRIVER=zfs`, `data/veho-lab`), through `lab.local.env`; `size` goes only to a pool in a loop file | This host's root file system is nearly full; the labs move their pools to `/data` |

## 3. The courses

| Course | Does | Replaces |
| --- | --- | --- |
| `up.star` | Layer 1: pool, network, project, the VM with its cloud-init, running, cloud-init done. Layer 2: the inner LXD's bootstrap (preseed, trust), the regions' NAT (`table ip veho_nat`), the `db-X` and `s3-X` containers with their proxy devices. Layer 3: the state store and the S3 destinations | `lxd_up`, `lxd_vm_up`, `wan_nat`, `db_up`, `s3_up` |
| `snapshot.star` | Each inner container stopped and its snapshot `baseline` replaced; a baseline of the VM from before removed | The LXD part of `lab_snapshot` |
| `reset.star` | Each inner container with a baseline stopped and restored to it; the others, and the add-ons' networks and firewall table, removed | The LXD part of `lab_reset` |
| `start.star` | The VM with the settings' size, running; the inner containers running; the waits of `lab_start` (Patroni ready, Garage answering) | `lab_start` |
| `stop.star` | The inner containers, then the VM, stopped cleanly | `lab_stop` |
| `down.star` | The VM, the project with its profile devices, the network and the pool absent; only with `-p destroy=` the project's name | `cmd_down`, `lxd_down` |
| `nodes.star` | The veho nodes: up (containers, proxy devices), deploy (binaries and configuration staged by `lab.sh`, a node at a time, restarted) and down | `nodes up|deploy|down` |
| `addons.star` | Nexus, the OCI registries, Keycloak, OpenLDAP and the proxy node, each up or down by a parameter | `nexus|oci|keycloak|ldap|proxy up|down` |

`lab.sh` keeps its commands and their order. `up` runs the preflight and the PKI, then `up.star`, then `record`, then `snapshot` as today. `snapshot` runs the shell checks (no veho nodes, an empty database), then `snapshot.star`, then `start.star`. `reset` runs `reset.star`, then `start.star`, then `wan_restore`. `down` asks, then runs `down.star -p destroy=$LAB_PROJECT` and removes the state directory.

The stages of the work (§6) follow the table: `up`, `snapshot`, `reset`, `start`, `stop` and `down` first; then `nodes.star`; then `addons.star`. Until a stage is done, its commands keep their shell.

## 4. Requirements

- **R1.** `lab.sh up` on a host without the lab builds a lab that passes `lab.sh selftest`, the daytime suite (`lab.sh acceptance`) and an overnight campaign.
- **R2.** A second `lab.sh up` reports no change in the courses.
- **R3.** An object of the host's LXD with the same name and without `user.veho-lab=yes` stops `up` with the plugin's refusal, and is not changed.
- **R4.** `down` without `-p destroy=` the project's name removes nothing. With it, `down` removes only tagged objects of the host's LXD.
- **R5.** `lab.sh stop`, then `start` with new `LAB_LXD_*` sizes, applies them.
- **R6.** The preflight fails with a clear message when `sidereal` is missing or older than 0.3.0, or when the plugin does not answer (`sidereal plugin list`).
- **R7.** No password, key or token appears in a course's output, its events or the logbook: they are secrets from `.state`, and the files that hold them are written with `secret_data`.
- **R8.** `snapshot`, `reset`, `start` and `stop` keep their behaviour: the same checks, the same waits, the same state in `env.json`. What changes is where the baseline lives (§2, Baseline): a reset returns the containers and the inner LXD's networks, not the lab VM's own disk.

## 5. Threat model

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| A course removes something of the host's that is not the lab's | The outer endpoint changes and deletes only objects with `user.veho-lab=yes`; `down.star` refuses without `-p destroy=` the project's name, which `lab.sh` passes only after the prompt | A tag is a config key: anyone with access to LXD can set it on another object |
| The inner LXD's HTTPS listener is reached by someone else | It listens on the lab subnet only, reachable from this host and the lab's own instances; it trusts one client certificate, whose key stays in `.state` (mode `0600`); the plugin pins its server certificate | Anyone with this host's account can read `.state`, as today with the PKI |
| The inner endpoint has no owner tag, so a course can change any object there | Everything in the inner LXD is the lab's: it lives and dies with the VM | A mistake in a course can break the lab, which `reset` restores |
| A private key leaks through a course's events | Keys are generated and held by `lab.sh`; courses read them only as secrets, never through `lxd.file_get` or `local.read`, whose content appears in events. Host public keys and server certificates are the only files read that way | |
| A password leaks in a rendered configuration | `template.render` with a secret in its data returns a secret; `file.content(secret_data=...)` writes it; the redactor knows each password and the whole text | A secret the course passes as a plain string is not redacted: review checks every `secret(...)` |
| A download is replaced | etcd against the release's `SHA256SUMS` over HTTPS, Garage against the pinned SHA-256, the PGDG key against its pinned fingerprint; `file.download` checks before it moves the file in place | The same trust in GitHub's TLS as today |
| The LXD plugin binary is replaced | `sidereal.lock` pins its SHA-256; sidereal checks it before each start | Someone who can write the plugin directory already runs as the operator |
| SSH accepts a host it should not | Host keys come from the instances through LXD's API, not from the network; `known_hosts` is not consulted | The LXD API itself is the root of trust, as `lxc exec` is today |

## 6. Steps

1. This spec, reviewed.
2. sidereal 0.3.0 with the changes of §7, released.
3. Stage 1, developed against a lab of its own: project `veho-lab-dev` on 10.246.0.0/24 with its pool on `/data`, through `lab.local.env`. `up`, `snapshot`, `reset`, `start`, `stop`, `down`; `selftest` passes; a second `up` changes nothing.
4. Stage 2, `nodes.star`: `lab.sh acceptance` passes on the dev lab.
5. Stage 3, `addons.star`: each add-on's tests pass.
6. Acceptance on the real lab: `lab.sh down`, `lab.sh up` through the courses (the pool moves to `/data`), `selftest`, the daytime suite, a second `up` that changes nothing; then an overnight soak (rule 14), checked hourly (rule 15).
7. `veho-lab.md` §2 and §6 point to this spec; the README's lab section names sidereal and the plugin as requirements of the host; the shell the courses replaced is removed.

ligo's lab, from which veho's `lxd.sh` and `inner.sh` were copied (`veho-lab.md` §9), can follow the same path once this one is done.

## 7. What the rebuild changed in sidereal

| Change | Why | Where |
| --- | --- | --- |
| `host(..., jump = <Host>)`: a host made at run time can be the jump of another | The VM exists only once a course made it; it is not in the fleet | sidereal PR #35, spec §5 |
| `template.render` with secrets in its data returns a secret | Patroni's YAML and Garage's TOML hold passwords | sidereal PR #35, spec §4 |
| `file.unpack(host_src = ...)`: an archive on the host already | etcd is downloaded on the container by `file.download`, then unpacked there | sidereal PR #36, spec §6 |

| `cmd.ensure(env = ..., secret_env = ...)`, given to both the check and the apply | The database roles, Garage's keys and slapd's debconf answers need passwords in the environment, never on a command line | sidereal PR #37 |
| `http.get` and `http.request` trust a private CA (`ca = <project file>`) | The nodes' readiness and Nexus's API answer with certificates of the lab CA | sidereal PR #38 |
| `http.request(user = ..., password = <secret>, secret_body = <secret>)`; Authorization dropped on a redirect to another host | Nexus's REST configuration as admin, with a body that holds the veho user's password | sidereal PR #40 |
| The plugin's start and stop succeed when the instance already reached the state asked for (LXD's autostart beat them) | A second `up` failed with "already running" | LXD plugin 0.1.1 |
| A network's `*.address` asked as `auto` keeps the address LXD chose | `ipv6.address = auto` changed the network on every `up` | LXD plugin 0.1.2 |
| `lxd.exec_query`: a command in an instance that never counts as a change | `cloud-init status --wait` made every `up` report changes | LXD plugin 0.1.2, its spec |

Still missing, worked around in the courses until it exists: debconf answers (slapd's) are set through `cmd.ensure` with `secret_env`; a `debian` plugin with a `debconf` operation is the fix.

## 8. Open questions

1. **Images.** The plugin has no image operations (sidereal `.specs/sidereal-lxd-plugin.md`, open question 2). The inner LXD pulls `LAB_IMAGE` itself; if that proves slow or flaky, an `lxd.image` operation in the plugin is the fix, not shell.
