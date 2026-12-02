# veho: deployment modes

This file specifies backlog item 43: how veho runs in three modes:

- **`full`**: three regions, Patroni and etcd;
- **`single`**: one node and one PostgreSQL, productive;
- **`development`**: one node and one PostgreSQL, with local users and passwords, to experiment.

It also specifies sign-in by password, against local users or an LDAP directory. It is part of `veho_specification.md` and builds on `veho-authentication.md`.

Status:
- The development mode was approved on 2026-11-25 (this file was then `veho-development-mode.md`).
- The three modes and LDAP were amended and approved on 2026-12-02.
- Implementation, in four steps: (1) the modes and their guards (§3, but the UI banner); (2) password sign-in and local users; (3) `dev.sh`, DM-T7, DM-T8; (4) LDAP. All four steps are done. The decisions of §2 were taken with the maintainer on those days.

**The development mode is not secure or reliable enough for real data.** One database is one point of failure, and a password is the only factor. The `single` mode is productive by design: it has one point of failure, the database, which the operator backs up.

## 1. Today

veho already runs on a single PostgreSQL with `checks: {quorum: warn}`. CI runs the integration tests that way (`test/ci/postgres.sh`), with a full node that runs jobs (`TestCLI`).

Shortcomings:
- The setup is long (roles, four DSNs, TLS, KEK, locations in SQL, bootstrap) and undocumented.
- No test kills a standalone node during a transfer.
- People can sign in only through an OIDC provider.

## 2. Decisions

### 2026-11-25

| # | Question | Decision |
| :--- | :--- | :--- |
| 1 | Configuration | One setting, `mode` (below). |
| 2 | Database | PostgreSQL in every mode, set up by one command in development. Not SQLite: DBOS supports it, but veho's store rests on row-level security, four roles, `SECURITY DEFINER` functions, advisory locks and about 174 statements written for PostgreSQL. A second store would isolate tenants in another way than production. |
| 3 | Where local users sign in | The Web UI and the CLI. |

### 2026-12-02

| # | Question | Decision |
| :--- | :--- | :--- |
| 4 | Modes | Three: `mode: full \| single \| development`, default `full`. |
| 5 | `single` | One node and one PostgreSQL, **productive**: small companies, local setups. It signs people in with OIDC or LDAP; API keys and SPIFFE as in `full`; no local users. |
| 6 | Growth | A `single` deployment grows into `full` on the same database: switching `mode` is a configuration change, which brings the quorum check back. Only a development database is marked, for good. |
| 7 | `development` | Every guard of §3. Local users, API keys, and SPIFFE (to try ligo). No OIDC, no LDAP. |
| 8 | LDAP | Allowed in `full` and `single` (§6). |

## 3. Guards

| | `full` | `single` | `development` |
| :-- | :-- | :-- | :-- |
| Nodes | many | one | one |
| `checks.quorum` | as configured | `warn` | `warn` |
| The other start-up checks (primary, synchronous commit, schema, clock) | as configured | as configured | as configured |
| Database mark | none | none | `development`, for good |
| `api.listen` | any | any | loopback, unless `development.allow_remote: true` |
| Sign-in of people | OIDC, LDAP | OIDC, LDAP | local users |
| Sign-in of services | API keys, SPIFFE | API keys, SPIFFE | API keys, SPIFFE |
| Visible | the metric | the metric, the start log | the metric, a warning at start and every hour, a banner on each UI page |

- **The database is marked** in development only.
  - `veho migrate --development`, on an empty database only, marks it as a development one, for good.
  - `veho serve` in development refuses an unmarked database, and in `full` or `single` it refuses a marked one. So a production database is never served in development mode, nor a development one in production.
- **One node** (`single`, `development`): a node refuses to start while another executor is live (`executors.last_seen` within `engine.lease_ttl`).
- **The quorum check** is the only one relaxed, to `warn`: one PostgreSQL has no standby. The primary, synchronous-commit, schema and clock checks keep their severity.
- **Sign-in by mode:** an `api.oidc` or `api.ldap` in development, or local users outside it, are configuration errors. The functions of local users refuse on an unmarked database (§4).
- **TLS** is always on, in every mode.
- **Visible:**
  - the metric `veho_mode` (a label per mode, 1 for the active one);
  - `AuthService.GetConfig` gives the mode;
  - `veho version --verbose --config FILE` prints it.

## 4. Local users (development)

- **Schema:** `local_users(id, username, password_hash, must_change, disabled_at, created_at, changed_at)`.
  - Usernames match `[a-z0-9][a-z0-9._-]{0,62}`.
  - No tenant column and no direct grant on the table: access is through `SECURITY DEFINER` functions, which fail on a database not marked as development.
- **Identity:** `local:<username>`, of issuer `local`. Entitlements of kind `local` give the tenant and the roles, as for any identity, and the caller names the tenant (`veho-authentication.md` §4).
- **Management:**
  - A `platform-admin` creates, lists, disables, enables and deletes users, and sets or resets passwords: `LocalUserService`, `veho localuser create|list|disable|enable|delete|set-password`, and the UI.
  - A password is read from a file or standard input, never an argument.
  - A reset sets `must_change` and ends the user's sessions and tokens, as do disabling and deleting.
- **First user:** `veho bootstrap localuser <name> --platform-admin` makes the first one, and prints a random password once.
- **Passwords:**
  - Argon2id (19 MiB, 2 passes, 1 lane; `golang.org/x/crypto`, already a dependency);
  - 12 to 128 characters, no composition rules.
- **Forced change:** a user whose `must_change` is set can only change the password. Changing it needs the current one and ends the other sessions.

## 5. Sign-in by password (local users and LDAP)

Local users (development) and LDAP (`full`, `single`) sign in the same way. Only the check of the password differs: the Argon2id hash for a local user, a bind for LDAP (§6).

- **Limits:**
  - At most 4 password checks at once per node (Argon2id's memory; a directory's load).
  - Failures are limited per address and per username. The username's limit slows attempts down; it does not lock the account.
  - An unknown user gets the same answer, and costs the same work, as a wrong password.
- **The token:** a sign-in gives an access token, `vehol_` and 32 random bytes.
  - Its SHA-256 is stored with its kind (`local`, `ldap`), issuer (`local`, the directory's name), subject and groups.
  - It lasts 8 hours and is revocable.
  - It is a bearer credential of the API, through the same interceptors as the others.
  - The table is shared, so any node of a `full` deployment serves any token.
- **Web UI:**
  - A form at `/ui/login/{name}` (`local`, or a directory's name), with the double-submit pre-login cookie of ligo §7.3.
  - The session then holds the token as it would hold an OIDC access token (`veho-authentication.md` §6.2), without refresh.
  - `/ui/login` offers every OIDC issuer and directory of the node.
- **CLI:**
  - `veho auth login` asks for the username and the password on the terminal, without echo, and caches the token.
  - `veho auth logout` revokes it.
  - `AuthService.GetConfig` lists the password sign-ins (`local`, or the directories by name) beside the OIDC issuers. With several, `--issuer` picks one.
- **Availability:** `AuthService.PasswordLogin`, `ChangePassword` (local users only) and `Logout` answer `Unimplemented` where the mode has no password sign-in.
- **Step-up:** step-up does not apply to a password sign-in. The sensitive operations that need it with OIDC accept a password session as it is (the residual of DM-2).

## 6. LDAP (`full`, `single`)

- **Configuration:**
  ```yaml
  api:
    ldap:
      - name: corp                  # the issuer of the identities, [a-z0-9-]{1,32}
        url: ldaps://ldap.example:636   # or ldap://…:389 with start_tls: true; plain LDAP is refused
        start_tls: false
        ca_file: /etc/veho/ldap-ca.crt
        bind_dn: cn=veho,ou=services,dc=example
        bind_password_file: /etc/veho/ldap.secret   # 0600, read at start, never logged
        user_base: ou=people,dc=example
        user_filter: "(&(objectClass=person)(uid={username}))"
        id_attribute: entryUUID     # stable; the username may be renamed
        group_base: ou=groups,dc=example
        group_filter: "(member={dn})"
        group_attribute: cn
        timeout: 5s
  ```
- **Sign-in:**
  1. The username must match the same pattern as a local one (`[a-z0-9][a-z0-9._-]{0,62}`), and the password must not be empty: an empty password makes an unauthenticated bind, which succeeds.
  2. veho binds as `bind_dn` and searches `user_base` with `user_filter`, the username escaped (RFC 4515). Exactly one entry must match.
  3. veho binds as that entry's DN with the password.
  4. As `bind_dn` again, veho searches `group_base` with `group_filter`, the DN escaped, and reads `group_attribute`.
  5. Any failure is the same answer to the person, and a reason in the log and the audit.
- **Identity:** `ldap:<name>#<id_attribute value>`.
  - Groups are `<name>#<group>`, matched by entitlements of kind `ldap` with `group`, and by grantees `group:<name>#<group>` (`veho-authentication.md` §3.1).
  - The UI shows the username as the person's name.
- **Re-check:** on a call, a token whose directory entry was last checked more than 5 minutes ago is checked again (search, groups).
  - An entry that is gone, or no longer matches `user_filter`, ends the token.
  - Changed groups are stored and apply from that call on.
  - A directory that cannot be reached keeps the token, until its expiry at most, and logs it.
- **Library:** `github.com/go-ldap/ldap/v3`.
- **Several directories** may be configured. Each is an issuer of its own.

## 7. One command (development)

`test/dev/dev.sh up [DIR]`:
1. builds veho;
2. starts PostgreSQL in a container with a persistent volume;
3. prepares TLS, roles, the marked schema, the KEK, one location (`local`), a tenant (`dev`) and two local users: `admin`, a platform administrator, and `dev`, the tenant's administrator;
4. writes `veho.yaml`, starts the node, and prints the URL and the two passwords, once.

Its other commands: `down` stops it and keeps the data; `reset` removes everything after a confirmation; `status` shows it. A later `up` rebuilds veho, applies the migrations and restarts the node on the same data.

`test/dev/check.sh` runs DM-T7 and DM-T8 on an instance of its own, which it removes; `test/single/check.sh` runs SM-T1, SM-T2 and SM-T6 on real processes (one node in mode single with PostgreSQL and OpenLDAP containers, a second one refused, then both in mode full on the same database); CI runs both on every push.

It shares its PostgreSQL part with `test/ci/postgres.sh`. Its container name, port and directory are its own, so it does not touch the lab or CI's database.

The Setup Guide gets two chapters:
- the development mode: `dev.sh`, and a PostgreSQL that already exists;
- a single node: the database, TLS, a directory or an OIDC provider, backups, and growing into `full`.

## 8. Threat model

| ID | Threat | Mitigation | Residual |
| :--- | :--- | :--- | :--- |
| DM-1 | The development mode is enabled on a production deployment | The database's mark; one node; no OIDC or LDAP; loopback; visible. `single` is productive by design and is not guarded as non-production | An operator who builds a development database and then puts real data in it |
| DM-2 | Password guessing | Argon2id or the directory's own policy; the limits; 12 characters for local users | Weak passwords within the rules; no second factor, and no step-up |
| DM-3 | Sign-in as a denial of service (Argon2id's memory, the directory's load) | 4 checks at once, the limits before the check | Sign-ins slow down under attack |
| DM-4 | Finding which usernames exist | The same answer and cost | — |
| DM-5 | A stolen token or cookie | Hashed in the database, 8 hours, revocable, TLS | Malware on the person's host |
| DM-6 | A password in a log, the shell history or the process list | Read from the terminal, a file or standard input; a canary test | — |
| DM-7 | Local users survive into production | The mark; the functions refuse | — |
| DM-8 | LDAP filter injection through the username or a DN | The username's pattern; every value escaped (RFC 4515) | — |
| DM-9 | A cleartext or spoofed directory reads passwords | `ldaps://` or StartTLS only, verified against `ca_file` | A compromised directory |
| DM-10 | An empty password signs in through an unauthenticated bind | Refused before any bind | — |
| DM-11 | A person removed from the directory, or from a group, keeps access | The re-check every 5 minutes on use | Up to 5 minutes; until the token's expiry while the directory cannot be reached |
| DM-12 | The service account's password leaks | A file, `0600`, read at start, never logged; the account needs only search rights | Root on the node |
| DM-13 | Enumeration or guessing through LDAP | The limits and the same answer of §5 | The directory's own lockout policy may lock accounts |

## 9. Acceptance

| ID | Test |
| :--- | :--- |
| DM-T1 | Development: `serve` refuses an unmarked database, a live second executor, `api.oidc`, `api.ldap`, and a non-loopback address without `allow_remote`; `migrate --development` refuses a database that is not empty |
| DM-T2 | Outside development: the local functions refuse, `LocalUserService` and `ChangePassword` are `Unimplemented`, the local form is `404`, and a local token is refused |
| DM-T3 | Users: create, sign in, forced change, reset (the sessions end), disable, enable, delete; a tenant admin is refused |
| DM-T4 | Sign-in through the UI and the CLI; entitlements, tenants and roles behave as for OIDC |
| DM-T5 | Wrong password and unknown user: the same answer, and a comparable time; the limits; the right password still works from another address |
| DM-T6 | Canary: no password or token in a log, audit event, error or database column |
| DM-T7 | One node and one PostgreSQL: the node is killed (`SIGKILL`) during a transfer, then PostgreSQL is; after each restart the job ends and its copies are intact |
| DM-T8 | `dev.sh up` from nothing to a job that succeeds; `down`, `up` keeps the data; `reset` leaves nothing |
| SM-T1 | The guards of §3 per mode: `single` refuses a second live executor and a marked database, warns on the quorum, accepts any address; `full` refuses a marked database |
| SM-T2 | LDAP sign-in through the UI and the CLI; group entitlements and grants apply; two directories, each an issuer |
| SM-T3 | Injection (`*`, `)`, `\`, NUL in the username), an empty password, a filter matching two entries: refused, the same answer |
| SM-T4 | Re-check: a user deleted or moved out of the filter, or removed from the group that entitles it, loses access within 5 minutes |
| SM-T5 | A directory that cannot be reached: sign-in fails cleanly, existing tokens keep working until expiry, the log says so |
| SM-T6 | A `single` deployment switched to `full` on the same database, then a second node joins, and the jobs and tokens carry over |

LDAP tests run against an OpenLDAP container in CI (`test/ci/ldap.sh`) and against the lab's directory (`lab.sh ldap up`), which the six nodes use (`TestLDAPLab`: the CLI on each node, a token of one region on another, the re-check, the Web UI). Fuzz tests cover the username and token parsers, and the LDAP escaping.

## 10. Open

- `dev.sh` needs Docker or Podman. Without one, the Setup Guide's chapter for an existing PostgreSQL applies.
