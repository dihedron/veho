# veho: the lab's LXD layer as sidereal courses

**Status:** proposed 2026-12-22, for review. Requirements: `veho-lab.md` §2 and §6 (the lab and `lab.sh`), AGENTS.md rules 10 and 14. Reference: sidereal's own lab, which made the same move (sidereal `.specs/sidereal-lab.md` §3, `test/lab/*.star`), and the LXD plugin (sidereal `.specs/sidereal-lxd-plugin.md`).

## 1. Purpose and scope

The lab's LXD objects on the host are made today by `lxc` commands in `test/lab/lib/lxd.sh`, `inner.sh` and `snapshot.sh`. This spec moves the outer layer, the objects of the host's LXD, into sidereal courses run with the LXD plugin. A course says what the lab is. It applies only the differences, shows them as diffs, and never changes or deletes an LXD object without the lab's tag. A second `up` changes nothing.

In scope (the host's LXD):

- the storage pool, the network and the project with its default profile (`lxd_up`, `lxd_down`)
- the lab VM `lxd`: its creation from `LAB_IMAGE` with cloud-init, its size, its address, running or stopped, the wait for its agent and for cloud-init (`lxd_vm_up` up to `vm_wait`, `vm_wait`, `cloud_init_wait`)
- the VM's snapshot `baseline`, its restore, and the resize on start (`lab_snapshot`, `lab_reset`, `lab_start` and `lab_stop` for the VM itself)
- `down`

Out of scope, and unchanged:

- **The inner LXD and everything inside the VM:** the preseed, the region bridges, the containers, their proxy devices, the WAN, PostgreSQL, Patroni, etcd, Garage, the veho nodes. They keep running through `lxd exec lxd -- lxc ...` (§5, open question 1).
- **`lab.sh` as the interface** (`veho-lab.md` §6): the same commands with the same results. The preflight, the PKI, `env.json`, the checks before a snapshot (no veho nodes, an empty database) and `selftest` stay in shell.

## 2. Decisions

| Decision | Choice | Why |
| --- | --- | --- |
| Tool | sidereal v0.2.0 or later, and its LXD plugin 0.1.0 or later, pinned by hash in `test/lab/sidereal.lock` | The plugin manages LXD objects idempotently, with an owner tag and ETags; sidereal's lab uses it |
| Where the courses live | `test/lab/`: `sidereal.yaml`, `sidereal.lock`, `lab.star`, `snapshot.star`, `reset.star`, `down.star`, and `settings.star` for what they share | Next to `lab.sh`, as in sidereal's lab |
| Settings | `lab.sh` passes those of `lab.env` as parameters (`-p project=... -p network=...`); the courses' defaults are those of `lab.env` | `lab.env` and `lab.local.env` stay the only place to change the lab |
| Tag | `owner = "user.veho-lab"` on every endpoint: the plugin sets it to `yes` on what it creates, and refuses to change or delete what lacks it | The same key as today (`veho-lab.md` §2), so a lab built by `lab.sh` today is the courses' lab |
| No fleet | The courses use only API operations; `sidereal.yaml` has no `fleet` | Nothing in the outer layer logs in to a machine over SSH |
| Retries | Where `lxd_once` retries a timed-out `lxc` once (storage pool, snapshot), the course uses `attempt` and tries once more | The same tolerance of a slow snap, in the open |
| Running sidereal | The `sidereal` on the `PATH`, a release, as in sidereal's lab; the preflight checks its version and that the plugin answers (`sidereal plugin list`) | The lab tests veho, not sidereal |

## 3. The courses

| Course | Does | Replaces |
| --- | --- | --- |
| `lab.star` | Pool (`dir`, or another driver with `LAB_STORAGE_SIZE`), network (`ipv4.address` the lab gateway, NAT, `ipv6.address=auto`, `ipv6.nat`, `dns.domain=veho.lab`), project (`features.images=false`, `features.profiles=true`) with `root` and `eth0` in its default profile; the VM `lxd` (`type = "virtual-machine"`, `limits.cpu`, `limits.memory`, `cloud-init.user-data`, root size `LAB_LXD_DISK`, `eth0` with `ipv4.address`), running, `wait_agent = True`, then `cloud-init status --wait` through `lxd.exec` | `lxd_up`, `lxd_vm_up` up to `vm_wait` |
| `snapshot.star` | The VM stopped, the snapshot `baseline` deleted if present, taken again | The LXD part of `lab_snapshot` |
| `reset.star` | The VM stopped (forced), restored to `baseline` | The LXD part of `lab_reset` |
| `lab.star` with the VM stopped | The size of the settings applied, then running: `lxd.instance` sets `limits.*` and the root size of a stopped VM before it starts | The LXD part of `lab_start` |
| `down.star` | The VM, the project with its profile devices, the network and the pool absent; it runs only with `-p destroy=` the name of the project | `cmd_down`, `lxd_down` |

`lab.sh` keeps the order: `up` runs the preflight and the PKI, then `lab.star`, then the inner LXD, the WAN, the databases and the S3 services as today. `snapshot` runs the shell checks and stops the inner containers, then `snapshot.star`, then starts the lab as `lab_start` does. `reset` runs `reset.star`, then the shell's start. `down` asks, then runs `down.star -p destroy=veho-lab` and removes the state directory.

`lab.sh` can build the cloud-init user data: it passes it to `lab.star` as a parameter. A course may also read `lab_vm_cloud_init`'s output as a file of the project. Writing the user data as a template next to the courses, rendered with `template.render`, is the cleaner path and the one sidereal's lab took (`user-data.yaml`).

## 4. Requirements

- **R1.** `lab.sh up` on a host without the lab builds the same lab as today. `lab.sh selftest`, the daytime suite and an overnight run pass on it.
- **R2.** `lab.sh up` on a lab built by today's `lab.sh` changes no LXD object, because its tags and settings match. A second `up` reports no change in the courses.
- **R3.** An object of the same name without `user.veho-lab=yes` (a pool, a network, a project) stops `up` with the plugin's refusal, and is not changed.
- **R4.** `down` without `-p destroy=veho-lab` removes nothing. With it, `down` removes only tagged objects.
- **R5.** `lab.sh stop` then `start` with new `LAB_LXD_*` sizes applies them, as today.
- **R6.** The preflight fails with a clear message when `sidereal` is missing or older than v0.2.0, or when the plugin does not answer.

## 5. Threat model

| Threat | Mitigation | Residual risk |
| --- | --- | --- |
| `down` or a course removes something that is not the lab's | The plugin changes and deletes only objects with `user.veho-lab=yes`; `down.star` refuses without `-p destroy=` the project's name, which `lab.sh` passes only after the prompt | A tag is a config key: anyone with access to LXD can set it on another object |
| The LXD plugin binary is replaced | `sidereal.lock` pins its SHA-256; sidereal checks it before each start | Someone who can write the plugin directory already runs as the operator |
| The plugin has root on the host through LXD's socket | It is the same access `lxc` has today. The plugin holds no other credentials, and the courses connect only to the local socket | A faulty plugin can do what LXD allows: the tag guards against mistakes, not against the plugin |
| A secret of the lab (the PKI, passwords) leaks through the courses | The courses handle no secret: the PKI and the passwords stay in the state directory and the shell | |
| The cloud-init user data carries something unexpected | It is built from `lab.env` and versioned files; the course's diff shows it before it changes the VM | |

## 6. Steps

1. This spec, reviewed.
2. The courses and `lab.sh` changes, developed against a lab of their own: project `veho-lab-dev` on a free /24 (sidereal's lab uses 10.246 and 10.247; the other labs use 10.248 to 10.254). `lab.sh` takes it through `lab.local.env`.
3. Acceptance, an overnight run (AGENTS.md rule 14): `lab.sh down` of the lab today's `lab.sh` built, `lab.sh up` through the courses, `selftest`, the daytime suite, then a second `up` that changes nothing.
4. `veho-lab.md` §2 and §6 point to this spec; the README's lab section names sidereal and the plugin as requirements of the host.

ligo's lab, from which veho's `lxd.sh` and `inner.sh` were copied (`veho-lab.md` §9), can follow the same path once this one is done.

## 7. Open questions

1. **The inner LXD.** The plugin reaches an LXD over HTTPS with a client certificate and a pinned server certificate. The preseed could add an HTTPS listener on the VM's address and trust a client certificate of the state directory. Courses could then manage the region bridges, the profiles, the containers and their proxy devices too. The cost is a listener and a trust inside the VM. The gain is that the whole LXD layer is declarative. Proposed: not in this step; decide after the acceptance.
2. **The images of the inner containers** (`inner_image`) are copied into the inner LXD's store. The plugin has no image operations (sidereal `.specs/sidereal-lxd-plugin.md`, open question 2), so they stay in shell either way.
