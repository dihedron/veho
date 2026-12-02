# veho: the Web UI

This file specifies veho's Web UI (backlog 19): pages for the platform administrator and the people of a tenant, served by every node. It is part of `veho_specification.md`; its login and sessions are `veho-authentication.md` §6 (step A5), its threats T-34 of `veho-threat-model.md`. It follows ligo's Web UI (`../ligo/internal/server/ui`, `../ligo/web`), whose patterns it copies.

Status: **approved** (2026-11-30), with the decisions of §10.

## 1. Decisions

1. **Server-rendered, with HTMX.** Go's `html/template`, pages and fragments embedded in the binary (`go:embed`, as the other static text), HTMX 4 vendored and checked by its SHA-256 (as ligo's `web/static/VERSIONS`), no build step, no JavaScript framework, no external CDN. A page works without JavaScript for reading; HTMX swaps fragments (filters, paging, a job's progress, the forms' validation).
2. **A client of the API, in process.** Each handler calls the API's own handlers with the session's access token as the bearer and the session's tenant (`veho-authentication.md` §6.2): authorisation, quotas, rate limits, validation and audit are the API's. The UI has no second authorisation path and no database access of its own but its sessions.
3. **On every node, under `/ui/`**, on the API's listener (`api.listen`), off by default (`ui.enabled`). A forwarded node serves the UI too: its calls go through the in-process API, which forwards as any call (`veho-forwarding.md`). A browser reaches only `/ui/`: it never calls `/v1` itself, so a client of the UI needs no access to the API beyond that listener.
4. **People sign in with OIDC** (authorisation code with PKCE, `veho-authentication.md` §6.1); API keys and SPIFFE are for applications, never for the UI. Local users and passwords are the development mode's (backlog 43), not this specification's.
5. **The look:** ligo's stylesheet adapted (a light and a dark theme, the system's choice), veho's symbol. Accessible: labels on every control, keyboard navigation, focus visible, contrast at WCAG 2.2 AA.

## 2. Pages

Every page shows the person, the tenant (chosen at login, changed from the sidebar's switcher) and the role, and offers only what the role allows; the API refuses the rest anyway. The look is recorded in `DESIGN.md` (redesigned 2026-12-01: a sidebar shell at Stripe-dashboard craft, light and dark following the system, and the copies meter, one segment per destination, on the dashboard, the jobs and a job's page).

**A tenant's people** (by the permissions of their active role, `veho-authentication.md` §3; before A3: `admin`, `operator`, `viewer`):

| Page | What it shows and does | Calls |
| :--- | :--- | :--- |
| Dashboard | Jobs running, accepted, failed in the last 24 h; the last failures with their error; the destinations' endpoints whose last network check failed | `ListJobs`, `ListEndpoints` |
| Jobs | The list: state, source, copies, progress, labels, age; filters (state, source endpoint, label, since), paging | `ListJobs` |
| A job | Its source (path, pinned, objects, size, format, OCI options), its policy, each destination (state, phase, objects done/failed/total, bytes, last error), refreshed while it runs; its transfers (paged, filtered by destination, state, written) and its objects; Cancel and Retry | `GetJob` (long poll), `ListTransfers`, `ListObjects`, `CancelJob`, `RetryJob` |
| Submit | Source endpoint and path (a prefix with a trailing `/`), the OCI options for an `oci` source or a layout, a named policy and version or an inline policy (where the tenant allows it, SEC-21) in the policy editor (§3a), labels; the policy validated before submission | `ValidatePolicy`, `CreateJob` |
| Policies | The named policies and their versions, a version's document, a new version in the policy editor (§3a), who may use each (grants) | `ListPolicies`, `GetPolicy`, `CreatePolicy`, `ValidatePolicy`, `GetGrants`, `SetGrants` |
| Endpoints | The list with their driver, location and last network check; one endpoint's configuration; create and update with a form built from the driver's configuration schema; check the network flows, test | `ListEndpoints`, `GetEndpoint`, `ListDrivers`, `CreateEndpoint`, `UpdateEndpoint`, `CheckEndpoint`, `ListEndpointChecks`, `TestEndpoint` |
| Secrets | Names, versions and dates, never values; set, replace, delete | `SecretService` |
| Webhooks | The list, create, test, rotate (the new secret shown once), delete | `WebhookService` |
| Service accounts | Accounts and their keys; create a key (shown once), revoke, disable | `AdminService` |
| Entitlements and settings | Who may enter the tenant with which roles; the tenant's settings | `AdminService` |
| Roles (amended 2026-12-01) | The built-in and custom roles; a custom role in a matrix: entities as rows, actions as columns, each cell a choice of scope (none and the scopes that the entity supports); a built-in role copied as a start; only the permissions the person's role holds can be set (`veho-authentication.md` §3.4) | `RoleService` |
| Sessions | The person's sessions; end one | the session store (§4) |

**The platform administrator:** the tenants (create, suspend, quotas), their entitlements, everyone's sessions. A platform administrator does not see inside tenants (SEC-4).

## 3. Live updates

A running job's page refreshes its destinations with HTMX every 2 seconds, sending the job's `ETag` (`If-None-Match`): an unchanged job is a `304` and moves nothing, as the CLI's `job wait` does. Nothing streams: a page left open costs one conditional request every 2 seconds, which the API's rate limits already bound, and no stream counts against the API's cap. The refresh stops when the job settles.

## 3a. The policy editor

A policy (a new version, or an inline policy at submission) is edited in two tabs over one document:

- **Form:** the destinations (endpoint chosen from the tenant's, path, location constraints), the completion (`min_copies`, `on_satisfied`), the spread and the other fields of the policy schema, each with its label, help and error.
- **Advanced:** the policy's JSON in a text area, to paste, copy and edit inline.

The two stay aligned both ways, and the server does the conversion, so there is no second parser in the browser: switching tab, or a change in either one (HTMX, debounced 500 ms), posts the current tab's content; the server parses it (`policy.Parse`), validates it (`ValidatePolicy`) and renders both the form and the canonical JSON, with errors on the field or the JSON's line. JSON that does not parse keeps the Advanced tab as typed, with the error, and leaves the form as it was until it parses. Fields the form cannot show (a schema field it does not know yet) are kept: the form shows them as a read-only note pointing to Advanced, and a form edit never drops them. Without JavaScript the Advanced tab alone works, validated on submission.

## 4. Login and sessions

**Amended 2026-12-01:** after the tenant, the person picks the role, among those available there (`veho-authentication.md` §4); both are kept in the session, shown in the header, and changed from it. The pages offer what the active role's permissions allow, at their scopes, and the API refuses the rest.

**Amended 2026-12-02 (theme):** the account menu has a theme switch, System, Light or Dark: a radio group of three icons, each with its name for assistive technology and as a tooltip, and arrow keys between them. System (the default) follows the system's preference; Light or Dark is kept in this browser's `veho_theme` cookie (`Path=/ui/`, a year, `SameSite=Strict`, `Secure`; not a secret, no personal data), from which the server renders the page's `data-theme`, so a page never flashes the other palette. The palettes are unchanged.

**Amended 2026-12-02:** the header names the person by the ID token's `name`, else `preferred_username`, else `email` (the token verified at the login, kept encrypted in the session; nothing new stored), and the account menu shows that name over the identity's name (`oidc:<issuer>#<sub>`), which entitlements and the audit use. Without those claims the header shows the identity's name. The display name is personal data: shown to the person only, never logged nor audited.

As `veho-authentication.md` §6, which this specification implements (step A5): the sealed login cookie, the callback per issuer, the session row with its tokens envelope-encrypted, idle 30 minutes and absolute 8 hours, refresh under a row lock, logout and back-channel logout, cookies never on `/v1` nor bearers on `/ui`.

## 5. Security (T-34)

- **XSS:** every value through `html/template`'s contextual escaping; no `template.HTML` of data; JSON (policies, configurations, errors) shown escaped in `<pre>`; a Content-Security-Policy with a per-response nonce and no `unsafe-inline` or `unsafe-eval` (HTMX's CSP extension, as ligo); `X-Content-Type-Options: nosniff`.
- **CSRF:** `X-CSRF-Token` on every non-`GET`, and `Sec-Fetch-Site: same-origin` or `Origin` equal to `ui.external_origin`, checked before the session is touched (`veho-authentication.md` §6.2); `SameSite=Strict` on the session.
- **Clickjacking:** `frame-ancestors 'none'`, `X-Frame-Options: DENY`.
- **Secrets on screen:** a secret's value is never shown; an API key or a webhook secret is shown once, on a page with `Cache-Control: no-store`; forms that carry secrets use `autocomplete="off"`.
- **Open redirects:** a destination is a path under `/ui/` (no scheme, no `//`).
- **Leaks:** no token, cookie or secret in a log, an error page or a URL (AU-T16); error pages show the API's problem, never a stack.
- **Abuse:** the API's rate limits apply to the UI's calls; logins are rate-limited per address.

## 6. Configuration

`ui.enabled` (default `false`), `ui.external_origin` (the origin people use, `https://host[:port]`, required when enabled), `ui.issuers[]` (`name`, the name of an `api.oidc` issuer, whose tokens the API verifies as any other; `client_id`, the UI's confidential client, distinct from every `audience`; `client_secret_file`, mode `0600` or tighter; `scopes`, default `openid offline_access`), `ui.session.idle` (30m), `ui.session.absolute` (8h, at most 168h).

The issuer is named rather than repeated: the UI's access tokens are the API's bearer tokens, so its issuer must be one the API trusts, with its URL and CA.

## 7. Tests (written first)

| ID | Test | Kind |
| :--- | :--- | :--- |
| UI-T1 | Every template renders with hostile data (tags, quotes, `javascript:` URLs, Unicode controls) escaped; fuzzed | unit, fuzz |
| UI-T2 | The vendored files' SHA-256 match `VERSIONS` | unit |
| UI-T3 | Login and sessions against the test identity provider: AU-T14, AU-T15 | integration |
| UI-T4 | Each page against a test API with each role: what is offered and what is refused, the API's refusal shown when forced | integration |
| UI-T9 | The policy editor: form to JSON and JSON to form give the same canonical document for every policy of the test corpus; unknown fields survive a form edit; invalid JSON keeps the text and the form; fuzzed round trip | unit, fuzz |
| UI-T5 | A job's page refreshes while it runs and stops when it settles; an unchanged job is a `304` | integration |
| UI-T6 | Secrets never in a response; a key shown once with `no-store`; CSRF refused without the token, with another origin, and before the session is touched | integration |
| UI-T7 | In Chrome (chromedp): log in, submit a job with a named policy, watch it to the end, cancel and retry another; create an endpoint from its driver's schema; no CSP violation reported; keyboard-only navigation of the job page | browser |
| UI-T8 | Lab: the UI on two nodes, a session used on both, a node killed between two pages | lab |

## 8. Documentation

The Operator's Guide gains a chapter on the Web UI (enabling it, its identity provider client, the pages); the Setup Guide its configuration; Architecture and Design 03 (components) and 09 (threats).

## 9. Order of work

1. Login and sessions (A5), with UI-T3. **Done** (2026-11-30): `internal/ui`, AU-T14 and AU-T15 in `cmd/veho/ui_integration_test.go`, UI-T1 and UI-T2 for the pages so far, fuzzing of the destination and the login cookie. Left to the pages that need them: step-up from the UI (the login takes `acr_values`; the pages that call a sensitive method send the person to it, step 4), everyone's sessions for the platform admin (step 5).
2. The layout, the dashboard, the jobs and a job (reading), UI-T1, UI-T2, UI-T5. **Done** (2026-11-30): the dashboard at `/ui/`, `/ui/jobs` (filters and paging swap the table, which the server sends alone to htmx (Trusted Types refuse a whole page's scripts), plain links and forms without JavaScript), `/ui/jobs/{id}` with its transfers and objects paged, and its live part `/ui/jobs/{id}/live` polled with `If-None-Match` from the part's `data-etag`; the navigation and the role on every page. UI-T5 is a unit test (the live part polls while the job is not settled, and stops when it is) and `TestUIJobs` (the `304`, the settled page, another tenant's job not found); UI-T1 is fuzzed over every page. The dashboard and the endpoints list read each endpoint's newest complete check in one call, `ListEndpoints` with `last_check` (admin only).
3. A job's actions and submission. **Done** (2026-11-30): Cancel (confirmed) and Retry on a job's live part, offered to `operator` and `admin` by the state that allows them; `/ui/jobs/new` with the source (and its OCI options), a named policy and version or an inline policy as JSON (the editor's Advanced tab alone until step 4), validated with `ValidatePolicy` before `CreateJob`, and labels; each form carries a fresh idempotency key, so a form sent twice makes one job. An htmx refusal is an alert: in the form for `409` and `422`, else in the page's error container (as ligo). Tested in `TestUIJobs` and `TestSubmitRequest`.
4. Policies (the editor, UI-T9), endpoints, secrets. Policies and step-up **done** (2026-11-30): `/ui/policies`, a policy's versions and grants, a new policy or version in the editor, and the editor at submission. The editor keeps the document as decoded JSON, so a field the form does not show survives a form edit; `/ui/policies/editor/sync` answers as the person types with the messages and the other tab out of band (the focus stays), `/ui/policies/editor` re-renders it on a tab switch. Validation is the API's (`ValidatePolicy`) and the JSON's line. UI-T9 in `editor_test.go` (fuzzed: a policy through the form is the same policy) and `TestUIPolicies`. Its fuzzing found that `policy.Parse` took a field's name in any case (`encoding/json`): it now refuses it. A sensitive method refused for step-up sends the person to the issuer's login with its `acr_values`, back to the page; the new session takes the old one's tenant and ends it. Endpoints **done** (2026-11-30): `/ui/endpoints`, an endpoint with its last network checks (an admin's, NC-5), create and update with a form built from the driver's schema (a field per property: text, number, a choice for an enum or a boolean, a line per item of a list of strings, JSON for anything else), test and check. The schema comes from a new method, `EndpointService.ListDrivers` (`GET /v1/drivers`, any role). The dashboard shows the endpoints' checks to an admin only: it failed for the other roles before. Secrets **done** (2026-11-30): `/ui/secrets` for an admin, the names, versions and dates, set (a new version for a name in use), delete; the value's CRLF made LF, and in no response (UI-T6, `TestUISecrets`). Step 4 is done.
5. Webhooks, service accounts, entitlements, settings, sessions; the platform pages. **Done** (2026-11-30): for a tenant's admin, `/ui/webhooks` (a webhook's secret shown once at creation and at rotation, events, enable and disable, test, delete), `/ui/accounts` (service accounts, their keys created with a lifetime and shown once, revoked; disable, enable, delete), `/ui/entitlements` and `/ui/settings`; for the platform administrator (the session's tenant `platform`), `/ui/tenants` (create; a tenant's state and quotas, an empty quota left as it is), the platform's service accounts, and everyone's sessions on `/ui/sessions`, any of which they may end (audited). A credential shown once is a fragment of the response to its action, `no-store` as every response. Tested in `TestUIAdmin` and `TestTenantUpdate`. Two gaps of the API, not the UI's: a platform administrator cannot manage a tenant's entitlements (`AdminService`'s entitlement methods are a tenant admin's), so a new tenant's first admin is still `veho bootstrap entitlement`; and the platform's own entitlements have no method.
6. The browser tests (UI-T7), the lab (UI-T8), the documentation. Browser tests and documentation **done** (2026-11-30): UI-T7 is `TestUIBrowser` (chromedp, Chrome headless, in the integration tests and in CI), which also confirms in a real browser what the other tests check from the server's answers: the editor's sync with the focus kept, its out-of-band swaps and tab switch, the confirmation of Cancel, the alerts in place; the Operator's Guide's chapter 9, the Setup Guide's identity-provider client, Architecture 03 and 09. UI-T8 **done** with the Keycloak lab (`veho-authentication.md` A4b): `TestUIKeycloak` signs in on veho-a1, uses the session on veho-c1 with veho-a1 killed, steps up with a one-time code, signs out (Keycloak's session ending too), and sees Keycloak's back-channel logout end another session. Step 6 is done.

## 10. Decisions taken (2026-11-30)

1. **Live updates:** polling with `ETag` every 2 seconds (§3), not Server-Sent Events: no stream held against the API's cap.
2. **Policies:** a structured form with an Advanced tab of JSON, aligned both ways by the server (§3a).
3. **The listener:** the API's. A port of its own (to expose the UI without the API) is not needed now: the browser never calls `/v1`; it can be added later as `ui.listen`.
