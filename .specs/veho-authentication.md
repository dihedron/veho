# veho: authentication

This file specifies backlog items 37 and 38: how people (Web UI, CLI) and applications authenticate to veho, what their identities may do, and how veho takes part in the ligo ecosystem. It is part of `veho_specification.md`; it extends `veho-api-server.md` §3 and §4, `veho-cli.md` §2 and `veho-tenancy.md` §6, which it amends (§12). The pages of the Web UI are backlog 19; the local users of the development mode are `veho-deployment-modes.md`.

Status: approved, 2026-11-25, with the open points of §15; steps A1, A2, A3, A4 (A4a and A4b) and A5 implemented (§13); A3b not. The decisions of §2 were taken with the maintainer the same day. **Amended and approved 2026-12-01:** the authorisation model of §3 and §4 (a permission matrix, built-in and custom roles, one role active per call) replaces the ladder of roles; A3 is rescoped on it (§13). The implemented steps keep their roles until A3 maps them (§3.3).

## 1. Today

API keys, OIDC bearer tokens, X.509-SVIDs and JWT-SVIDs are implemented (`veho-api-server.md` §4). Reading the code for this design found these gaps, which it closes:

| # | Gap | Closed in |
| :--- | :--- | :--- |
| G-1 | **Cross-tenant lockout.** An identity entitled in two tenants is refused, and a tenant admin may entitle any issuer and subject. The admin of one tenant can therefore lock out the users of another, or a platform administrator who uses OIDC or SPIFFE. | §4 |
| G-2 | Grantees carry no issuer (`oidc:<sub>`, `group:<name>`): with two OIDC issuers, equal names share their grants within a tenant. | §3.1 |
| G-3 | A job does not record its creator, and job access is by role only: any `operator` reads, cancels and retries every job of its tenant. | §3.5 |
| G-4 | Idempotency keys are unique per tenant, not per caller: a caller that repeats another's key and request gets that caller's job. | §3.3 |
| G-5 | An API key cannot be rotated: each key creates a principal, whose name is unique, so a replacement needs a new name and new grants. A key may never expire. | §8.3 |
| G-6 | The principal of an OIDC or SPIFFE identity is its entitlement, so all the members of a group share one rate limit. | §3.1 |
| G-7 | A node does not start when an OIDC issuer is unreachable, although API keys, SVIDs and running transfers do not need it (NFR-3). | §5 |
| G-8 | T-01 promises a bounded token lifetime; only the expiry is checked. | §5 |
| G-9 | T-32 says that every authentication failure is audited; `admit` logs it but emits no audit event. | §10 |
| G-10 | Infrastructure as code cannot provision a tenant: a platform administrator creates it, but only `veho bootstrap` (the database) can give it its first admin. Entitlements have no unique key, so a repeated create makes a duplicate. Locations exist in SQL only, and tenants cannot be deleted. | §8.4, §8.5 |
| G-11 | `Submit` reads the tenant's state without a lock and `Retry` does not read it. Today both are covered by authentication, which refuses a suspended tenant, except for calls already admitted; a tenant that drains stays able to authenticate. | §8.5 |

## 2. Decisions (2026-11-25, amended 2026-12-01)

| # | Question | Decision |
| :--- | :--- | :--- |
| 1 | An identity entitled in several tenants | OIDC, SPIFFE and local callers always name the tenant, or `platform`. Entitlements still decide; the name selects among them. |
| 2 | Web UI session | Server-side: an opaque cookie, its hash and the envelope-encrypted OIDC tokens in PostgreSQL. The UI sends the access token through the API's interceptors. |
| 3 | CLI login | `veho auth login`: authorization code with PKCE on a loopback port; `--device` for hosts without a browser. |
| 4 | Applications | Workload identity first (SPIFFE, then OIDC). API keys for callers with neither: mandatory expiry, several active keys per service account. veho issues no tokens by exchange. |
| 5 | Job access of a ligo-bound workload | ~~A new lowest role `member`~~ The built-in role `submitter` (2026-12-01), with no tenant-wide right; a new grant `view`; jobs record their creator. |
| 6 | SPIFFE matching | RE2, full match, as ligo's sources. |
| 7 | The right of ligo's plugin | A narrow built-in role `integrator`. |
| 8 | MFA | At the identity provider, with an optional step-up per issuer (RFC 9470). |
| 9 | Authorisation (2026-12-01) | A permission is entity · action · scope (`own`, `granted`, `tenant`, `platform`); roles are sets of permissions, built-in and, per tenant, custom (§3). Per-policy grants narrow `granted`. |
| 10 | Several entitlements (2026-12-01) | They make roles available; the caller activates one per call (`X-Veho-Role`), with no union of rights (§4). |

## 3. Principals and permissions

### 3.1 Identity names

An identity has one canonical name, used in grants, job creators, rate limits and audit events:

| Kind | Name |
| :--- | :--- |
| API key | `key:<service account>` |
| OIDC | `oidc:<issuer>#<sub>` (an issuer URL has no fragment, so the first `#` separates) |
| SPIFFE | `spiffe://<trust domain>/<path>` |
| Local (development mode) | `local:<username>` |
| LDAP (`full`, `single`; `veho-deployment-modes.md` §6) | `ldap:<directory>#<id>` (the entry's `id_attribute`, by default `entryUUID`) |

A grantee is an identity name, `group:<issuer>#<group>`, or `entitlement:<id>`, which is every identity that the entitlement matches. `policy_grants.entitlement_id` references the entitlement and cascades on its deletion. Rate limits are keyed by tenant and identity name, not by entitlement or role.

### 3.2 Permissions

Decided with the maintainer on 2026-12-01: a permission is **entity · action · scope**, and a role is a set of permissions. The catalogue is fixed in code; `RoleService.ListPermissions` returns it.

| Entity | Actions | Scopes |
| :--- | :--- | :--- |
| `job` | `list`, `read` (with watch, transfers, objects), `submit`, `cancel`, `retry` | `own`, `granted`, `tenant`; `cancel` and `retry` `own` or `tenant` |
| `policy` | `list`, `read`, `create` (a new name, or a new version), `delete`, `grant` (read and set its grants) | `granted`, `tenant`; a new name needs `tenant` |
| `endpoint` | `list` (with the drivers), `read`, `create`, `update`, `delete`, `test` (with the network checks) | `tenant` |
| `secret` | `list`, `read` (its metadata; values are write-only), `write`, `delete` | `tenant` |
| `webhook` | `list`, `read`, `create`, `update`, `delete`, `rotate`, `test` | `tenant` |
| `entitlement` | `list`, `read`, `create`, `delete` | `tenant` |
| `role` | `list`, `read`, `create`, `update`, `delete` | `tenant` |
| `serviceaccount` | `list`, `read`, `create`, `update` (disable, enable), `delete`, and its keys: `key-create`, `key-list`, `key-revoke` | `tenant`, `platform` |
| `settings` | `read`, `update` | `tenant` |
| `managedaccess` | `list`, `read`, `put`, `delete`; `suspend` (and resume) | `own`, `tenant`; `suspend` `tenant` only, so that an integrator cannot lift its own containment (amended at the implementation, 2026-12-01) |
| `tenant` | `list`, `read`, `create`, `update`, `delete` | `platform` |
| `location` | `list`, `read`, `create`, `delete` | `platform` |
| `session` | `list`, `delete` | `platform` (every person lists and ends its own sessions without a permission) |

Scopes:

- `own`: the objects whose owner is the caller's identity name: a job's `created_by`, a managed access's owner.
- `granted`: the objects that the caller's grants reach (below), and its own jobs.
- `tenant`: every object of the active tenant; it includes `granted` and `own`.
- `platform`: the platform's objects (tenants, locations, platform service accounts, every session). It never includes a tenant's contents (SEC-4).

A permission is written `entity.action:scope`, as `job.submit:granted`. Per-policy grants (SEC-21) narrow `granted`, and say on **which** policies an action is possible; the role says **whether** it is:

| Grant on policy P | Gives at `granted` |
| :--- | :--- |
| `submit` | `job.submit` under P; `policy.list` and `policy.read` of P |
| `view` | `job.list` and `job.read` of every job under any version of P; `policy.list` and `policy.read` of P |
| `read` | `policy.list` and `policy.read` of P |
| `manage` | `policy.create` (a new version), `policy.delete` and `policy.grant` of P; `policy.read` of P |
| `submit_inline` (no policy) | `job.submit` with an inline policy, where the tenant's `inline_policies` allows it |

`job.submit:tenant` submits under every policy and, where the tenant allows it, inline. `submit` does not imply `view`, nor `view` `submit`; `manage` implies neither. A retry at `own` also needs `job.submit` on the job's policy at that time (SEC-21).

### 3.3 Built-in roles

| Role | Permissions |
| :--- | :--- |
| `tenant-admin` | Every action of every tenant entity at `tenant` |
| `operator` | `job.submit:granted`; `job.list`, `job.read`, `job.cancel`, `job.retry` at `tenant`; `policy.list`, `policy.read`, `endpoint.list`, `endpoint.read` at `tenant`; `policy.create`, `policy.delete`, `policy.grant` at `granted` (so that `manage` gives an operator what it gave before; added at the implementation, 2026-12-01) |
| `reader` | `list` and `read` of `job`, `policy` and `endpoint` at `tenant` |
| `submitter` | `job.submit:granted`; `job.list`, `job.read` at `granted`; `job.cancel`, `job.retry` at `own`; `policy.list`, `policy.read` at `granted` |
| `integrator` | `managedaccess.list`, `read`, `put`, `delete` at `own`; `policy.list`, `policy.read` at `tenant` |
| `platform-admin` | `tenant.*`, `location.*`, `serviceaccount.*`, `session.*` at `platform`; no tenant entity |

A built-in role cannot be changed or deleted. Before 2026-12-01 the roles were `viewer` (now `reader`), `operator` (unchanged: it still needs a grant to submit) and `admin` (now `tenant-admin`); the never-implemented `member` is `submitter`.

### 3.4 Custom roles

- A tenant's roles are made with `RoleService` (`role.*:tenant`, `tenant-admin` among the built-in roles): a name (`^[a-z][a-z0-9-]{0,62}$`, not a built-in one) and a list of permissions from the catalogue, at most `tenant` scope. An unknown entity, action or scope is `400`.
- **No escalation.** The caller must hold, in its active role, every permission it puts in a role or takes out of one: a custom role can never be more than its author.
- A role that an entitlement or a service account names cannot be deleted (`409 in_use`). A change applies from the next call; a running `WatchJob` is checked again within `Reauthorise` [60 s].
- Creating, changing and deleting roles is *sensitive* (§5) and audited.
- Custom roles of the platform are not offered (backlog).
- **Giving a role is held to the same rule** (decided at the implementation, 2026-12-01): an entitlement or a service account that a caller creates may name only roles that the caller's active role covers, so that `entitlement.create` in a custom role cannot hand out `tenant-admin` (AU-18).
- **Implemented (A3.2, 2026-12-01):** `veho.roles`, with `veho.check_roles` on the entitlements and service accounts (a custom role's row is locked `KEY SHARE`, so that a deletion that runs at once waits and then finds it in use); the permissions of a custom role are read with the entitlements, in the same query (`entitlements_for`) or with the key (`authenticate_key`); an entry that the catalogue no longer knows gives nothing. `RoleService` (`internal/api/roles.go`), `veho role permissions|list|show|create|update|delete`, the UI's Roles page with the matrix; AU-T22 in `TestCustomRoles`.

### 3.5 Jobs

- `jobs.created_by` is the creator's identity name, immutable like the other columns of `veho-store.md` §3.
- `job.*:own` reaches the jobs with the caller's identity name; `job.list` and `job.read` at `granted` also reach the jobs of the policies on which it holds `view`.
- A job that the caller may not see is `404` (INV-4), and `ListJobs` omits it. The filter is in the query, not applied after the page is read.
- The unique key of an idempotency key is `(tenant_id, created_by, idempotency_key)`.
- The check that `WatchJob` repeats (API-11) tests the visibility of this job, not only the role.

## 4. The tenant and role of a call

One tenant and one role are active in a call; nothing is summed over entitlements (decided 2026-12-01).

- `X-Veho-Tenant` (gRPC metadata `x-veho-tenant`) names the tenant, or `platform` for the platform's roles. `platform` is a reserved tenant name.
- It is **required** for OIDC, SPIFFE and local identities, also with a single entitlement. If it were optional, a new entitlement elsewhere would again break a caller that omits it. Absent: `400 tenant_required`.
- An entitlement makes a set of roles available (`roles`, at least one); the roles available to an identity in a tenant are those of all its matching entitlements there. `X-Veho-Role` (`x-veho-role`) names the active one. It is **required** when more than one role is available (`400 role_required`), and may be omitted with exactly one. A role is available or not; its permissions are never merged with another's.
- A service account has one tenant and one role. Its headers are optional; one that names another tenant or role is refused.
- A tenant that does not exist, is suspended, or in which the identity has no entitlement, and a role that is unknown or not available: `403 not_entitled`, the same answer for all, after the credential has been verified. It counts as a failure for the address rate limit.
- `veho.entitlements_for` takes the tenant and the role, and returns the role's permissions, so that other tenants' entitlements can neither change the result nor slow it down, and authentication makes one query.
- The Web UI asks for the tenant and the role at login, keeps them in the session, shows them on every page, and offers a switch; it preselects only when there is a single choice. The CLI takes `--tenant` and `--as` (`VEHO_TENANT`, `VEHO_ROLE`; `--as`, not `--role`, which the commands that give roles already use); `veho auth login --tenant --as` stores defaults.
- `IdentityService.WhoAmI` returns the identity, its tenants and the roles available in each, and, when a role is active, its permissions. It is the one method that needs no tenant, and is refused without one to SPIFFE identities, whose patterns it would have to match in every tenant.

## 5. OIDC tokens

- **Access tokens only, as JWTs.** `aud` must contain the issuer's configured `audience`, which must differ from every client ID in the configuration (checked at load), so that an ID token is refused as a bearer token. Opaque tokens are not supported. Only asymmetric algorithms.
- `iat` is required, `exp − iat` at most `max_token_lifetime` [1h], a clock skew of 1 minute accepted.
- **An issuer that is down does not stop a node.** Discovery is tried at start and retried in the background with back-off. Until it succeeds, the tokens of that issuer get `503 unavailable`; everything else works.
- **Step-up.** With `step_up: {acr_values, max_age}` on an issuer, the methods marked *sensitive* need a token whose `acr` is in the list and whose `auth_time` is at most `max_age` old. Otherwise the answer is `401 step_up_required` with `WWW-Authenticate: Bearer error="insufficient_user_authentication"` and the values (RFC 9470); the UI and the CLI then sign in again with them. It applies to every token of that issuer, client credentials included: automation that administers veho uses SPIFFE or an API key, or an issuer without step-up.
- Sensitive: creating or changing secrets, endpoints, webhooks, entitlements, roles, API keys, grants, settings, tenants, local users. Deleting a tenant is sensitive too. Revoking, disabling and deleting an access are **not**, so that containment is never delayed.
- **Implemented (A4a, 2026-11-26):** the set is `sensitive` in `internal/api/interceptors.go`, checked by `TestSensitiveMethods`. Deleting a secret, an endpoint or a webhook counts as changing them; `CreateServiceAccount`, `EnableServiceAccount`, `CreateKey`, `RotateWebhookSecret` and `SetGrants` are sensitive; `RevokeKey`, `DisableServiceAccount`, `DeleteServiceAccount` and `DeleteEntitlement` are not. The gRPC error's `ErrorInfo` carries `acr_values` and `max_age` (seconds); REST adds them to `WWW-Authenticate`. An issuer's configuration is `api.oidc[].step_up: {acr_values, max_age}`; its `name`, `cli_client_id` and `scopes` serve §7. Decided with the maintainer: the target identity provider is **Keycloak** (§15), run in the lab (A4b).

## 6. Web UI sessions

### 6.1 Login

1. A `/ui/*` page without a session redirects to `/ui/login`; with several issuers the person picks one.
2. veho creates `state`, `nonce` and a PKCE verifier (S256) and redirects to the issuer. They travel in the cookie `__Host-veho_login` (`Secure; HttpOnly; SameSite=Lax; Path=/`, 10 minutes), sealed with AES-256-GCM under a cluster key stored wrapped by the KEK. Nothing is written to the database before a login succeeds. The cookie is `Lax` because the callback is a cross-site navigation, on which a `Strict` cookie is not sent.
3. The issuer redirects to `/ui/callback/<issuer name>`. One path per issuer, and `iss` (RFC 9207) when present, prevent a mix-up of issuers.
4. veho checks `state`, redeems the code with the verifier and the client secret, and validates the ID token (with `nonce`) and the access token (§5); both must have the same `sub`.
5. An identity without any entitlement gets no session, and a page that says so.
6. veho creates the session, sets `__Host-veho_session` (`Secure; HttpOnly; SameSite=Strict; Path=/`), clears the login cookie and answers `200` with a page that navigates to the destination. A redirect would still belong to the cross-site navigation, and the new cookie would be missing. The destination is a path under `/ui/` (no `//`, no scheme), else the dashboard.
7. The person picks the tenant and the role (§4), which are stored in the session and shown on every page. Each is preselected only when it is the only one, and never changes by itself.

### 6.2 The session

`ui_sessions(id_sha256, issuer, identity, subject, sid, tokens, wrapped_dek, kek_version, tenant, remote, user_agent, created_at, last_seen_at, refreshed_at)`, reached only through `SECURITY DEFINER` functions, since a session precedes its tenant. The tokens are envelope-encrypted (SEC-24), the associated data binding them to the session. Ending a session deletes its row. Each node prunes the rows past their timeouts every 5 minutes; a session's tokens are sealed again under the active KEK at each refresh, and a KEK is not retired while a session or the login cookie's key uses it (the cookie key is re-wrapped by the nodes). The CSRF token is not stored: it is an HMAC of the session cookie, so it changes with the session and reveals nothing of the cookie.

- Idle 30 minutes, absolute 8 hours (`ui.session`).
- The UI's handlers call the API in process, with the access token as the bearer and the session's tenant, so authorisation, rate limits and audit are the API's (SEC-22, SEC-23).
- A token near its expiry is refreshed under a row lock (5 s), since nodes share sessions and refresh tokens may rotate. A **refused** refresh (`invalid_grant`) ends the session. An **unreachable** issuer does not: the pages answer "identity provider unavailable" once the access token has expired, until the issuer answers or the session times out.
- Cookies are never accepted on `/v1` or gRPC, nor bearer credentials on `/ui`.
- Each non-`GET` request carries `X-CSRF-Token`, compared in constant time, and `Sec-Fetch-Site: same-origin` or an `Origin` equal to `ui.external_origin`. Both are checked before the session is touched (as ligo §7.3).
- `POST /ui/logout` deletes the row, revokes the refresh token (RFC 7009) and goes to the issuer's end-session endpoint. `/ui/backchannel-logout/<issuer name>` accepts OIDC back-channel logout by `sid` or `sub`.
- People list and end their own sessions; `session.*:platform` (a platform administrator), anyone's.

## 7. CLI login

- `veho auth login [--issuer <name>] [--device]`, `veho auth logout`, `veho auth status`. A public client with an ID of its own.
- The default flow listens on `127.0.0.1` at a random port and accepts one request with the right `state`. `--device` is the device flow (RFC 8628), which prints the issuer's host and a warning never to enter a code received from somebody else.
- `AuthService.GetConfig` (public) gives the issuers, the CLI client IDs and the scopes. The CLI prints the issuer's host before it opens the browser.
- Tokens are cached per API URL in `$XDG_CONFIG_HOME/veho/credentials.json` (0600, its directory 0700, refused otherwise as C8-3), written by rename, and refreshed under a file lock. They are sent to that API URL only.
- `VEHO_TOKEN`, `--token-file` and a client certificate take precedence over the cache. `--tenant` (`VEHO_TENANT`) names the tenant, and `auth login --tenant` stores a default.
- On `step_up_required` in a terminal, the CLI signs in again with the required values and repeats the call once. Elsewhere it fails with the code.
- **Implemented (A4a, 2026-11-26):** `cmd/veho/auth.go` and `credentials.go`, with `golang.org/x/oauth2`. The cache's lock is `flock(2)` on `credentials.lock` (the release targets are Linux only); a refresh re-reads the cache under it. `--idp-ca-file` (`VEHO_IDP_CA_FILE`) trusts an identity provider whose CA is not the system's, and is kept with the login for its refreshes. `veho auth logout` revokes the refresh token where the issuer publishes a `revocation_endpoint`.

## 8. Applications

### 8.1 SPIFFE

`api.spiffe.trust_domains` is a list of `{name, x509_bundle_file, jwt_bundle_file}`: the node's own and the federated ones. An SVID is verified against the bundle of its own trust domain only.

An entitlement of kind `spiffe` has either an exact `subject` or a `subject_pattern`:

- RE2, matched in Go against the whole SPIFFE ID, at most 512 bytes (ligo's limit). PostgreSQL's regular expressions are another dialect and are not used.
- `issuer`, the trust domain, is compared before the pattern, so a pattern cannot reach another domain.
- Only with **workload-safe** roles, so that a pattern that is too wide cannot make readers or administrators: every permission of the role is on `job` or is `policy.list` or `policy.read`, at `own` or `granted` scope (`submitter` is; a custom role may be). A role changed so that it is no longer workload-safe while a pattern names it is refused (`409 in_use`). An exact `subject` may have any role (§8.4).
- At most 1000 patterns per tenant. Compiled patterns are cached.
- **Implemented (A3.3, 2026-12-01):** `entitlements.subject_pattern`; `entitlements_for` returns the issuer's patterns in the named tenant and the API matches them (`authz.MatchPattern`, a cache emptied past 10 000 entries); the 1000 per tenant counted under an advisory lock (`quota_exceeded`); a role is checked workload-safe, and locked `KEY SHARE`, when a pattern names it, and cannot be widened while one does (`409 in_use`). Found by the fuzzer at the implementation: a pattern is compiled **alone** before it is anchored, since `)|(` would otherwise escape `\A(?:…)\z`. 1000 patterns cost about 40 µs an authentication (`BenchmarkPatterns`). AU-T10 and AU-T11 in `TestSPIFFEPatterns` and `TestTrustDomains`; `api.spiffe.trust_domains` replaces `api.spiffe.trust_domain`.

### 8.2 OIDC

Client credentials and Kubernetes projected service-account tokens (`sub` = `system:serviceaccount:<namespace>:<name>`) are entries of `api.oidc` like any other. A workload's entitlement is by subject.

### 8.3 Service accounts and API keys

- A service account (today's `principals` row) has a name, a tenant, a role and a state. Grants name it, so they survive the rotation of its keys. `veho serviceaccount create|list|show|disable|enable|delete`; `veho apikey create --service-account <name>`.
- At most 3 active keys each. The expiry is mandatory: 90 days by default and at most (`api.keys.{default_lifetime, max_lifetime}`). Bootstrap keys too; a new one is made from the database.
- Disabling a service account refuses all its keys at once.
- **Decided with the maintainer (2026-11-26):** deleting a service account deletes its keys **and every grant that names it** (`key:<name>`), in one transaction, so that an account created later with the same name starts with no access. Platform service accounts (`platform-admin`, no tenant) are managed over the API too, by a platform administrator calling for the platform; RLS shows them only to a transaction that set the platform's scope (`veho.in_platform()`).
- **Implemented (A2, 2026-11-26):** `AdminService.{Create,List,Get,Disable,Enable,Delete}ServiceAccount`, `CreateKey{service_account, expires_in}` (0 is the default lifetime; over the maximum `400`), `ListKeys{service_account}`. The limit of 3 active keys is a trigger that locks the account's row (`409 too_many_keys`), so it holds for keys created at once and for bootstrap. `veho bootstrap apikey` adds a key to an existing account of the same role; its keys live 90 days at most, as bootstrap reads no node's `api.keys`.

### 8.4 Automation that administers veho

An application may hold any role, `platform-admin` and `tenant-admin` included, by an entitlement with its **exact** SPIFFE ID (or OIDC subject). Terraform (backlog 35) and Ansible (backlog 36) are the first cases:

| Level | Entitlement | Provisions |
| :--- | :--- | :--- |
| Platform | `platform-admin`, made once with `veho bootstrap entitlement` | Tenants, their quotas and first admins, locations |
| Tenant | `tenant-admin` in that tenant | Endpoints, secrets, policies, grants, entitlements, service accounts, webhooks, settings |
| Workload | `submitter` | Nothing: it submits jobs under its grants |

- **First admin.** `CreateTenant` takes `initial_admins`: 1 to 10 exact identities or groups, entitled as `tenant-admin` in the same transaction, and audited. It is accepted at creation only: a platform administrator cannot later enter a tenant that exists (SEC-4), short of the break-glass of SEC-4 or `veho bootstrap` with the database.
- One identity may be `platform-admin` and `tenant-admin` of tenants, since each call names its tenant and role (§4). Separate IDs per level, and per tenant, are recommended: a stolen pipeline identity then has one level only.
- The pipeline's SPIFFE ID must be stable across runs, since a pattern cannot have these roles.
- **What the API needs for plan, apply and import**: a unique key on an entitlement (tenant, kind, issuer, subject or pattern or group: its roles changed by an update) with `Get`; `LocationService` (create, get, list, delete if unused; `platform-admin`); `DeleteTenant` (§8.5). Secret values stay write-only: their version and time detect drift.
- Step-up (§5) does not concern SPIFFE identities.

### 8.5 Deleting a tenant

Decided with the maintainer on 2026-11-25: a soft delete that drains and cannot be undone. `DeleteTenant` (`platform-admin`) marks the tenant `deleting`; its accepted jobs run to their end and no new job is accepted. Once it is drained, the tenant is removed for good. A grace period with a restore was considered and not adopted: Terraform deletes a tenant's resources one by one before the tenant, so it would protect only a part of them.

- **Asynchronous and idempotent.** The answer is `202` with the tenant: its state, its unsettled jobs and its pending webhook deliveries. A repeated call answers the same. After the removal, `GetTenant` is `404`. A suspended tenant can be deleted too. Its name is taken until the removal: creating it again is `409 tenant_deleting`. `UpdateTenant` cannot change it back (`409`).
- **`cancel_jobs: true`** also cancels the jobs at once, and may be sent later by a second call. Without it, the drain lasts as long as the longest job: at most until the jobs' deadlines, since a retry, which renews a deadline, is refused.
- **While `deleting`**, callers still authenticate, unless the tenant was suspended when it was marked: deleting it does not give access back. They may read, watch, cancel jobs, revoke keys and delete entitlements, grants and managed access, and replace the value of an **existing** secret, so that a job whose credential expires can still end. Everything else that changes the tenant is `409 tenant_deleting`: jobs, retries, endpoints, policies, new secrets, keys, entitlements, grants, webhooks, settings.
- **No race with a submission.** `Submit` and `Retry` take a shared advisory transaction lock on the tenant before they read its state; `DeleteTenant` takes it exclusively. A job is therefore either accepted before the mark, and drained, or refused.
- **Drained** means all of: every job has `settled_at` (not only a terminal state: after the rule is satisfied, transfers still run); every DBOS workflow of its jobs has ended (a job past its deadline is settled while a step may be in flight, and an upload is aborted with the tenant's credentials); no webhook delivery is pending (delivered or abandoned, `veho-webhooks.md`). Since nothing new is accepted, a drained tenant stays drained.
- **Removal**, by housekeeping under its lock, in the next pass [30 s]: first entitlements, grants, keys and service accounts, so that no caller is admitted any more; then the DBOS workflows, the jobs in batches, webhooks, policies, endpoints and secrets, and the tenant's row last. Each batch is its own transaction and can be repeated: a node that dies, or a call that was already admitted and wrote a row, leaves the rest to the next pass. The work is in `SECURITY DEFINER` functions that refuse a tenant that is not `deleting` and drained.
- **Destination data is never touched** (`veho-tenancy.md` §7). The job history and the secrets go with the tenant, whatever `jobs_retention` says; the audit log keeps the events `TENANT_DELETE`, `SYSTEM_TENANT_DRAINED` and `SYSTEM_TENANT_REMOVED`.
- **ligo**: unbind first. While `deleting`, the plugin can still delete its managed access; after the removal its entitlement is gone too, and its cleanup gets `403 not_entitled`. `DeleteTenant` answers with the number of managed accesses that remain.
- **Terraform** destroys a tenant's resources before the tenant. An endpoint that a retained job references refuses its deletion (`409 in_use`), so a destroy of a tenant that has been used stops before it reaches the tenant. The provider (backlog 35) waits for `404`, with a timeout. The guide recommends `prevent_destroy` on tenants, which is the protection against an accidental destroy, and a timeout or `cancel_jobs` that suits the longest job.
- `DeleteTenant` is *sensitive* for step-up (§5).

## 9. ligo

veho knows nothing of ligo. A veho `PlatformProvider` plugin in ligo (its own specification, there) calls veho's API.

| ligo | veho |
| :--- | :--- |
| Platform | A veho deployment |
| Jurisdiction | A tenant (the map is in the plugin's configuration) |
| Target | One named policy of the tenant |
| Access level `submit` | Permission `submit`: submit, and handle one's own jobs |
| Access level `submit+view` | `submit` and `view` |
| Access level `view` | `view` |
| Source: trust domain and SVID regex | The managed access's trust domain and pattern |
| Binding ID | The managed access's `external_ref` |
| Annotations | Endpoint and policy names, for the workload to use |

`ManagedAccessService` (`managedaccess.*`: `integrator` at `own`, `tenant-admin` at `tenant`):

- `PutManagedAccess(external_ref, {trust_domain, pattern, policy, permissions})` creates or replaces, in one transaction, an entitlement whose only role is `submitter` and its grants to `entitlement:<id>`. Permissions: `submit` and `view` only. The same call again changes nothing. This is `EnsureTarget`.
- `DeleteManagedAccess(external_ref)` removes both; deleting a missing one succeeds. This is `CleanupTarget`.
- `GetManagedAccess`, `ListManagedAccess`: at `own`, the caller's only.
- **Ownership.** The creator's identity name is the owner, and `external_ref` is unique per owner. Nobody else changes it, and the ordinary entitlement and grant calls refuse it (`409 managed`); `SetGrants` replaces only the unmanaged grants of a policy.
- **Containment.** A tenant admin may `SuspendManagedAccess` and resume it: suspended, it matches nobody, and a `Put` does not lift it, so reconciliation cannot undo it. An admin may also delete it; the owner's next `Put` makes it again.
- **Revocation** applies to the next call, and to a running `WatchJob` within `Reauthorise` [60 s]. Jobs already accepted run to their end.
- A policy with managed grants cannot be deleted (`409 in_use`).
- **Implemented (A3.4, 2026-12-01):** `veho.managed_access` (unique `(tenant, owner, external_ref)`, `external_ref` `[A-Za-z0-9._:-]{1,128}`); its entitlement (`managed_access_id`, cascading) of kind `spiffe` with the pattern and the role `submitter`, and its grants to `entitlement:<id>` (`policy_grants.entitlement_id`, cascading); a principal's grantees include `entitlement:<id>` for every entitlement that matched it. `entitlements_for` leaves out a suspended access's entitlement. A put that changes nothing writes nothing and emits no event. `ManagedAccessService` at `/v1/managed-access/{external_ref}` (`owner` names another's, for a tenant admin; for anyone else it is `404`); a put and a resume are *sensitive*. The ordinary calls answer `409 managed` (deleting the entitlement, giving or taking its grants; a managed grant sent back unchanged by `SetGrants` is kept). `veho managedaccess list|show|put|suspend|resume|delete`; no page in the Web UI yet. AU-T12 and AU-T13 in `TestManagedAccess`.

## 10. Audit, limits, metrics

- Audited: logins and logouts, session ends with their reason, refused credentials (per address and kind, summed per minute so that a flood does not fill the log), `not_entitled` and `role_required`, step-up refusals, service accounts, keys, roles (with their permissions before and after a change) and managed access. Each event names the active role.
- Never in a log, an error or an event: tokens, codes, cookies, verifiers, client secrets, passwords.
- Metrics: `veho_auth_total{kind,result}`, `veho_ui_sessions`, `veho_oidc_issuer_up{issuer}`. No label carries a subject.

## 11. Threat model

| ID | Threat | Mitigation | Residual |
| :--- | :--- | :--- | :--- |
| AU-1 | A tenant admin locks out or redirects an identity of another tenant by entitling it | The tenant is always named, and the lookup is limited to it (§4) | A person may see an unexpected tenant in the switcher and pick it: it is shown on every page and never preselected among several |
| AU-2 | Confusion of token types or audiences (an ID token, a token of another service) | API audience distinct from all client IDs; asymmetric algorithms; `sub` equal in both tokens (§5, §6.1) | An issuer that puts the API audience in other services' tokens |
| AU-3 | Login CSRF, code injection, issuer mix-up | `state` and `nonce` in a sealed cookie, PKCE, a callback per issuer, `iss` | — |
| AU-4 | Open redirect after login | Only a path under `/ui/` | — |
| AU-5 | Theft of a session cookie (T-34) | `__Host-`, `HttpOnly`, `Strict`, strict CSP, timeouts, listing and ending sessions, step-up | Malware on the person's host |
| AU-6 | A database dump gives tokens or sessions (T-28) | Only hashes of cookies; tokens envelope-encrypted and bound to their session | — |
| AU-7 | CSRF on the UI | Strict cookie, CSRF token, origin checks | — |
| AU-8 | Device-code phishing | Not the default; a warning; the issuer may disable the grant | A person who enters an attacker's code |
| AU-9 | A hostile API URL makes the CLI sign in elsewhere | TLS verified; the issuer's host is printed; tokens are cached per API URL | A person who ignores the host |
| AU-10 | A pattern that is too wide, or expensive | RE2 is linear; 512 bytes; 1000 per tenant; workload-safe roles only (§8.1); trust domain compared first | `.*` still gives a whole trust domain the grants: ligo's regex policy and the audit |
| AU-11 | A stolen plugin identity | `integrator`: `submitter`, `submit` and `view` only; own objects only; suspend; tenants mapped one by one | It can grant any SVID of the configured trust domains `submit` on any policy of those tenants, until it is suspended or its entitlement is deleted |
| AU-12 | A federated trust domain asserts another's IDs | Each SVID is verified against its own domain's bundle | — |
| AU-13 | An identity provider that is down, or slow | Background discovery; cached keys; bounded refresh; other credentials unaffected | No new UI logins meanwhile: a CLI with an API key |
| AU-14 | A long-lived key leaks (C7-1) | Mandatory expiry, rotation without downtime, disabling the account | Until it is revoked. An administrator's API key also bypasses step-up: prefer OIDC for people |
| AU-15 | Reading or repeating another caller's job by its idempotency key | Keys are per creator | — |
| AU-16 | A stolen administration pipeline identity | Exact IDs only, short-lived SVIDs, an ID per level and tenant, `initial_admins` at creation only, audit, deleting its entitlement | Until it is deleted: the whole tenant, or the creation of tenants |
| AU-17 | A tenant is deleted by mistake or by a stolen platform identity | `platform-admin` only, step-up, audit, jobs drained rather than cut; the removal re-checks its conditions; `prevent_destroy` in Terraform | It cannot be undone: a tenant without jobs is gone at the next pass, with its history and secrets, short of a restore of the database; old backups still hold its wrapped secrets |
| AU-18 | Escalation through a custom role: an author puts in a role a right it lacks, or a pattern gets a wide role | The author must hold every entry it adds or removes (§3.4); roles at most `tenant`; patterns only with workload-safe roles; step-up and audit | A `tenant-admin` can still make any tenant role: it holds them all |
| AU-19 | A role changed or deleted while calls that it allowed are in flight | Each call reads its role's permissions when it is admitted; streams are checked again within `Reauthorise`; a role in use cannot be deleted | Calls already admitted end under the old permissions |
| AU-20 | A caller confused about the active role acts with more rights than it meant | One role per call, named whenever several are available; never a union; the UI shows the tenant and the role on every page | A person who picks the wider role |

## 12. Amendments to other specifications

Applied on 2026-11-25, at the approval; the amended texts say that the implementation is to come.

- `veho-tenancy.md`: SEC-2 (the tenant is one that the caller names among those its entitlements give), SEC-4 (`member`, `integrator`; on 2026-12-01 the role table, replaced by §3.3), SEC-16 (expiry), SEC-21 (`view`), SEC-22 (the login cookie is `Lax`; the session's tokens), §7 (deletion drains the jobs instead of cancelling them, and removes the tenant once it is drained instead of after the retention).
- `veho-api-server.md`: §3 (the tenant step), §4 (principals, tables, ambiguous identities, fail-fast issuers), §5 (idempotency, own jobs), §5.1 (grantees, `view`), §6 (`tenant_required`, `not_entitled`, `step_up_required`, `managed`, `tenant_deleting`).
- `veho-cli.md`: §1 and §2 (`auth`, `serviceaccount`, `--tenant`, the cache).
- `veho-threat-model.md`: T-01 (the tenant no longer comes from a claim), T-32, T-34; AU-1 to AU-17.
- On 2026-12-01 (the matrix): `veho-tenancy.md` SEC-4; `veho-api-server.md` §3, §4, §5, §5.1, §6 and `RoleService`; `veho-api.md` (`X-Veho-Role`, roles, `/v1/roles`); `veho-cli.md` (`role`, `--role`); `veho-webui.md` (the role at login, the role editor); `veho-threat-model.md` (AU-18 to AU-20).
- The schema is edited in place in `migrations/001_core.sql` (`veho-store.md` §5).

## 13. Steps

| Step | Scope | Needs |
| :--- | :--- | :--- |
| **A1** | Security fixes of what exists: tenant naming (G-1), identity names (G-2, G-6), job creators and idempotency (G-3, G-4), issuer start-up and token lifetime (G-7, G-8), audit (G-9). Implemented 2026-11-25 with AU-T1, AU-T2, AU-T3, AU-T5, AU-T6, AU-T7 (but the client IDs, A4) and the audit of AU-T16; G-1 was first proven by its test | — |
| **A2** | Service accounts and keys (G-5). Implemented 2026-11-26 with AU-T9 (§8.3) | A1 |
| **A3** | Rescoped 2026-12-01. **A3.1 implemented 2026-12-01**: the matrix and the built-in roles (`internal/authz`), the role of a call, `view`, today's roles mapped, with AU-T4 and AU-T23 (`internal/api/authz_integration_test.go`); A3.2 (custom roles and `RoleService`), A3.3 (patterns, several trust domains) and A3.4 (`integrator` and `ManagedAccessService`) implemented the same day: A3 is complete, but for AU-T18 (a ligo binding in the lab, with ligo's plugin). In full: the permission matrix and the built-in roles (§3.2, §3.3, mapping today's roles), the role of a call (§4), `view`, custom roles and `RoleService` (§3.4), patterns, several trust domains, `integrator` and `ManagedAccessService` | A1 |
| **A3b** | Administration by automation: `initial_admins`, entitlement keys, `LocationService`, `DeleteTenant` (G-10, G-11); before backlog 35 | A1 |
| **A4** | `GetConfig`, `WhoAmI`, CLI login, step-up. A4a (the code, against a test IdP) implemented 2026-11-26 with AU-T8 and AU-T17. A4b implemented 2026-11-30: Keycloak 26.8.2 in the lab (`lab.sh keycloak up|down`, `test/lab/lib/keycloak.sh`, the realm in `test/lab/keycloak/realm.json`: `veho-cli`, `veho-web`, the audience `veho-api`, a password for ACR 1 and a one-time code more for ACR 2), the nodes given `api.oidc` and the UI when it is up; `TestUIKeycloak` (UI-T8, AU-T8 with a real one-time code, sign-out, back-channel logout) and `TestCLIKeycloak` (AU-T17's device login) in the acceptance suite. Found against Keycloak: the CLI's device flow sends PKCE (Keycloak requires it of a client that requires it; the test IdP now does too); with Keycloak the UI must ask for `openid` alone, as `offline_access` makes its session an offline one that Keycloak's logout neither ends nor reports (Setup Guide) | A1 |
| **A5** | UI login and sessions. Implemented 2026-11-30 with AU-T14 and AU-T15 (`veho-webui.md` §9 step 1); step-up from the UI comes with its pages that call sensitive methods | A4; with backlog 19 |

## 14. Acceptance

| ID | Test |
| :--- | :--- |
| AU-T1 | Tenant B entitles a subject of tenant A, and a platform admin's: their calls that name A and `platform` still succeed (G-1); without a tenant `400`; an unknown tenant, a suspended one and an unentitled one give the same `403` |
| AU-T2 | Two issuers with the same `sub` and group: a grant to one gives nothing to the other |
| AU-T3 | Two people of one group have separate rate limits |
| AU-T4 | A `submitter` with `submit`: submits, sees, cancels and retries its own job; another's job is `404` and not listed, over gRPC and REST, pages included; after `submit` is revoked a retry is refused; with `view` it reads the policy's jobs and cannot cancel them |
| AU-T5 | The same idempotency key and request by two callers: two jobs |
| AU-T6 | A node starts with an unreachable issuer: API keys work, the issuer's tokens get `503`, and work once it answers |
| AU-T7 | Refused: an ID token, an HMAC or `none` signature, no `iat`, a lifetime over the maximum; a configuration whose audience is a client ID |
| AU-T8 | Step-up: a sensitive method without and with the right `acr` and `auth_time`; a revocation needs none |
| AU-T9 | Keys: rotation with two active keys keeps the grants; a fourth key, and an expiry over the maximum, are refused; disabling the account refuses all keys at once |
| AU-T10 | Patterns: full match (a prefix and a suffix around the ID do not match), trust domain, 512 bytes, a role that is not workload-safe refused (a custom one too), the 1001st refused |
| AU-T11 | Two trust domains: an SVID of each works; one signed by the other's CA is refused |
| AU-T12 | Managed access: `Put` twice changes nothing; `Delete` twice succeeds; another integrator and an admin cannot change it; `SetGrants` keeps it; suspended, it survives a `Put`; deleting it ends a `WatchJob` within `Reauthorise` |
| AU-T13 | Every method checks its permission: each built-in role, and a custom role with a single permission, is refused by every method outside its matrix (as API-T2); `own`, `granted` and `tenant` give the objects they say, and no more |
| AU-T22 | Custom roles: a role with an entry its author does not hold is refused (creation and update); an unknown entity, action or scope `400`; a built-in name `409`; deleting a role in use `409`; a change applies at the next call and ends a `WatchJob` that it no longer allows within `Reauthorise` |
| AU-T23 | The role of a call: two roles available and none named `400 role_required`; one available and none named works; an unavailable or unknown role `403 not_entitled`, as an unentitled tenant; the rights of one role never include another's; a service account naming another role refused; the UI's and the CLI's choice of role |
| AU-T14 | UI login against a test issuer: success; wrong `state`, `nonce`, `iss`, another issuer's callback, a replayed login cookie, an expired one; no entitlement; a destination outside `/ui/` |
| AU-T15 | Session: idle and absolute timeouts, refresh by two nodes at once, refused refresh, unreachable issuer, logout, back-channel logout; a cookie on `/v1` and a bearer on `/ui` refused; CSRF refused without touching the session |
| AU-T16 | A canary token, cookie, code and client secret appear in no log, audit event, error or clear-text database column (INV-5) |
| AU-T17 | CLI: loopback and device logins, refresh by two processes, a cache with mode 0644 refused, a token not sent to another API URL |
| AU-T18 | Lab: a ligo binding lets a workload submit, its revocation refuses the next call and ends its watch (with ligo's plugin) |
| AU-T19 | With SVIDs only: a `platform-admin` creates a location and a tenant with an `initial_admins` entry; that identity creates a secret, an endpoint, a policy, and a `submitter` entitlement with its grant; the member's job succeeds. The platform identity is refused inside the tenant; an identity with both roles works in each by naming it; a second create of the same entitlement is `409` |
| AU-T20 | Deletion: a running job ends with its copies intact and the tenant is then removed; a submission and a retry are `409`; an existing secret can be replaced, a new one not; with `cancel_jobs` the uploads are aborted before the secrets go; no row of the tenant is left in any table, DBOS's included, and the destination objects are |
| AU-T21 | Deletion under stress: submissions from many callers while the tenant is marked, 1000 times: each is refused or drained, none lost; the node is killed at each step of the removal and another finishes it; the name is free only afterwards |

Fuzz: the sealed login cookie, the return path, the tenant header, the identity-name parser. Benchmark: authentication with 1000 patterns in the tenant, against the submission latency of NFR-4. Lab (an overnight run, AGENTS.md rule 14): sessions and tokens while the issuer is stopped, slowed and restarted under load.

## 15. Open

- **Deleting the endpoints of a tenant that has been used.** An endpoint that a retained job references cannot be deleted (`409 in_use`, 90 days by default), and Terraform deletes endpoints before their tenant, so even an intended `terraform destroy` stops there (§8.5). To be analysed with the maintainer when `DeleteTenant` is implemented (A3b), and before backlog 35.
- Which identity providers must be supported, and whether they give JWT access tokens with a custom audience, refresh tokens, `acr` and `auth_time`. The design depends on the first two; step-up on the last two.
