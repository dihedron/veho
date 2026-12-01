# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **Operators, day to day:** infrastructure and storage operators (roles `operator`, `tenant-admin`) who watch job health, chase failed copies, retry or cancel jobs, and configure endpoints, secrets, webhooks, roles and access; at times during an incident (a region, a node or a destination down).
- **Application teams, occasionally:** tenant users (roles `submitter`, `reader`) who submit a replication job under a policy they are granted, and watch it to its end.
- **Platform administrators:** a few people (role `platform-admin`) who create and suspend tenants, set their quotas, and see everyone's UI sessions; they never see inside a tenant.

## Product Purpose

veho replicates large objects (big files, OCI images, prefixes of many objects) durably and asynchronously to any number of destination storage systems, anywhere: on premises or in other clouds. A client names a source and a distribution policy (which destinations, and when the job counts as done, such as 7 of 9 copies or 5 copies over 3 regions); veho writes the job down, copies, retries, resumes after node or region failures, and verifies. Success is a job that reaches its policy's goal, and an operator who can tell at a glance what is running, what failed and why.

The Web UI is one of three ways in, beside the API and the `veho` CLI; it never does more than the API allows the person's active role.

## Positioning

A control plane shared by nodes in three regions, so that a job survives the loss of a node, a region or the database's primary; a distribution policy that counts copies across a topology; storage drivers as plugins (S3, Swift, Glance, file, SFTP, FTP, HTTP, Nexus, OCI registries). The UI shows that machinery honestly: jobs, their destinations, transfers and objects, and the endpoints' network checks.

## Operating Context

- Served by every veho node (`/ui/`), rendered on the server (Go `html/template`) with htmx 4; the same in-process API serves it.
- People sign in through an OIDC identity provider (Keycloak in the lab), then choose a tenant and a role; the header shows both. Sensitive changes may ask for a stronger login (step-up).
- Multi-tenant: one tenant at a time; a platform administrator works in the scope `platform`.
- Used beside the CLI and the Operator's Guide; terms are the API's: job, destination, transfer, object, policy (named, versioned, or inline), grant, endpoint, driver, location, secret, webhook, service account, API key, entitlement, role, permission (entity · action · scope), managed access.

## Capabilities and Constraints

- Pages: dashboard (jobs running, accepted, failed in 24 h, recent failures, endpoints whose last network check failed); jobs (filtered, paged); a job (source, policy, destinations refreshed every 2 s while it runs, transfers, objects; cancel, retry); submit (source, OCI options, a named or inline policy, labels); policies and the policy editor (form and JSON tabs over one document), grants; endpoints (forms built from each driver's schema, test, network checks); secrets (never shown); webhooks; service accounts and API keys (a key shown once); entitlements; roles (a permission matrix); settings; tenants (platform); sessions; login; the tenant and role picker.
- Pages and actions follow the active role's permissions; the API refuses the rest.
- **Content Security Policy is strict, with Trusted Types**: no inline styles or scripts, no external fonts, images or CDNs; static assets are vendored and served from the binary (`internal/ui/web/static`), their SHA-256 pinned in `VERSIONS`.
- Light and dark themes.
- Secrets and keys are never redisplayed; credentials shown once carry `no-store`.
- A 0.5.0 preview: the UI is off by default (`ui.enabled`).

## Brand Commitments

- **Visual reference (chosen 2026-12-01):** the Web UI follows the Stripe dashboard's style and craft level: the category standard executed impeccably, after four rounds of other worlds were declined. Linear and Vercel set the same craft bar.
- **Dark is first-class:** the user asked for dark by default; both themes are complete, and the UI follows the system's preference.
- **The mark (chosen 2026-12-01):** an indigo tile with a white v and a green dot, a copy landed (`internal/ui/web/static/veho-symbol.svg`, and the lockup `docs/common/artwork/veho-logo.svg`); it replaces the gradient V and gold cube of 2026-11-25. The PDF guides take the UI's look (Source Sans 3, JetBrains Mono, its palette).

## Evidence on Hand

- Product documentation: `README.md`, the Setup Guide, the Operator's Guide (`docs/operators-guide/09-web-ui.md`) and Architecture and Design (`docs/architecture`).
- The veho mark, `internal/ui/web/static/veho-symbol.svg`, and the lockup `docs/common/artwork/veho-logo.svg`.
- No customers, testimonials or benchmarks for the UI; none may be invented.

## Product Principles

- **Truth over reassurance:** show the real state of a job, a destination or an endpoint, failures and their causes first; never hide an error behind a friendly word.
- **Fast to scan under pressure:** an operator during an incident finds what failed, where and why within seconds; occasional users find how to submit and watch without a manual.
- **The API's vocabulary and limits:** the UI names things as the API, CLI and guides do, and offers only what the active role may do.
- **Safe by construction:** destructive and sensitive actions are explicit and confirmed; secrets never shown; nothing runs that the CSP would not allow.

## Accessibility & Inclusion

WCAG 2.2 AA: contrast in light and dark, full keyboard use with visible focus, accessible names on every control, live regions for refreshed job state, reduced motion respected.
