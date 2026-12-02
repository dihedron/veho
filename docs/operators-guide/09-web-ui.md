# The Web UI

The Web UI is a set of pages for the people of a tenant and for the platform administrator, served by every node under `/ui/` on the API's own listener. It is off by default. A browser reaches only `/ui/`; the pages call the API inside the node, with the person's own token, so the roles, quotas, rate limits, validation and audit are the API's, and a person can do in the UI exactly what they could do with the CLI.

## Enabling it

The UI signs people in with an OIDC identity provider that the API already trusts (`api.oidc`), through a confidential client of its own; the Setup Guide describes the client. On every node:

```yaml
ui:
  enabled: true
  external_origin: https://veho.example.com     # what people type, without a path
  issuers:
    - name: corp                                # an api.oidc issuer
      client_id: veho-web
      client_secret_file: /etc/veho/ui-corp.secret   # mode 0600, owned by veho
  session: {idle: 30m, absolute: 8h}
```

`external_origin` must be the origin people use: it builds the redirect URIs and is the origin the UI accepts changes from. Behind a load balancer, give every node the same origin; sessions live in the state store, so any node serves any session, and a node can be stopped between two pages.

## Signing in and sessions

`/ui/login` offers the configured issuers (or goes straight to the only one). After the identity provider, a person with several tenants, or several roles in one, chooses a tenant and a role, and can change them from the switcher at the top of the sidebar, which shows both; a person with none is refused. The pages offer what the role's permissions allow. The platform administrator's scope is the tenant `platform`.

The account menu names the person by the identity provider's `name` claim (else `preferred_username`, else `email`), with the identity's name (`oidc:<issuer>#<subject>`) under it: that name is the one to use in entitlements and grants, and the one the audit records. Give the UI's client the `profile` and `email` scopes for the claims; without them the menu shows the identity's name only. The same menu switches the theme: System (the default, the system's preference), Light or Dark, remembered in this browser.

A session ends after `ui.session.idle` without a request, after `ui.session.absolute` in any case, on **Sign out** (which also revokes the refresh token and ends the session at the identity provider), when the identity provider's back-channel logout names it, or when it is ended from the **Sessions** page. Each person sees their own sessions there; the platform administrator sees everyone's and may end any one, which is audited (`UI_SESSION_ENDED`). Sessions are stored as the SHA-256 of their cookie, with the tokens encrypted under the KEK.

When the API asks for a stronger login (`step_up` on the issuer, for the methods that change a tenant's configuration or access), the UI sends the person through the identity provider again and back to the page they were on, in the same tenant.

### Local users (development mode)

A node in `mode: development` signs people in with local users, by username and password, and has no identity provider (`veho-deployment-modes.md`); every page shows a banner saying so. The first platform administrator comes from the database, and prints its password once:

```bash
veho bootstrap localuser admin --platform-admin
```

A platform administrator manages the others on the **Local users** page, or with `veho localuser create|list|disable|enable|delete|set-password` (the password from `--password-file` or `--stdin`, never an argument). A new user, and one whose password was reset, must change it at the next sign-in; a reset, a disable and a delete end the user's sessions. Entitle a local user as any identity, with kind `local`, issuer `local` and the username as subject. `veho auth login` asks a local user for the username and the password on the terminal, without echo; the token lasts 8 hours. Sign-ins are limited per address, and slowed per username after failures, never locked.

### LDAP directories

A node with `api.ldap` (modes `full` and `single`) offers each directory on `/ui/login`, beside the OIDC issuers; the UI needs no client of its own for them, and `ui.issuers` may then be empty. The form takes the directory's username and password; the account menu names the person by the username, with the identity's name (`ldap:<directory>#<entry's identifier>`) under it. The session lasts as long as its token, 8 hours at most, and ends at once when the directory's re-check finds the person gone. The password is changed in the directory, not in veho.

## The pages

| Who | Pages |
| :-------------------- | :--------------------------------------------------------------------------------- |
| Every role in a tenant | Dashboard (jobs running, accepted, failed in 24 hours, the last failures); Jobs, filtered and paged, as far as the role reaches; a job, with its destinations refreshed every 2 seconds while it runs, its transfers and objects; Policies and their versions; Endpoints (for the roles that read them); Sessions |
| A role with `job.submit`, `job.cancel`, `job.retry` | Submit a job; cancel and retry one (its own, for a `submitter`) |
| Anyone a policy's grants allow | A new policy or version in the policy editor; a policy's grants |
| A role with `role.list`, `role.create`, `role.update` | Roles: the built-in ones and the tenant's own; a role's permissions in a matrix of entities and actions, a scope for each, those the person's role lacks locked |
| `tenant-admin` | Endpoints created and changed from a form built from the driver's schema, tested and checked (and their checks on the dashboard); Secrets; Webhooks; Service accounts and keys; Entitlements; Settings |
| Platform administrator | Tenants (create, suspend, quotas); the platform's service accounts; everyone's sessions |

The **policy editor** has two tabs over one document: a form, and the policy's JSON (*Advanced*), to paste or edit directly. The server keeps them aligned as the person types, validates the policy as the API does, and keeps the fields the form does not show. A webhook's secret and an API key are shown once, when created or rotated: copy them then. A secret's value is never shown.

A page offers only what the person's role allows, but the API decides: a refusal is shown on the page with its reason. A new tenant's first administrator is still entitled with `veho bootstrap entitlement`, as a platform administrator cannot manage a tenant's entitlements.

## Troubleshooting

| What the person sees | Cause, and what to do |
| :-------------------- | :--------------------------------------------------------------------------------- |
| *The identity provider is unavailable* | The session's token has expired and the issuer cannot refresh it: check the issuer's reachability from the node; the session resumes when it answers |
| *The request was refused: reload the page and try again* | A change without the page's CSRF token or from another origin: usually a page left open across a sign-out, or `external_origin` different from what the browser shows |
| *You may not use veho* after signing in | The identity has no entitlement: add one (`veho entitlement create`, or `bootstrap entitlement`) |
| Back at the login page after every action | The session ended (idle or absolute timeout, sign-out elsewhere, back-channel logout), or the browser refuses `__Host-` cookies over plain HTTP: the UI needs HTTPS |
| A login loop on a sensitive action | The identity provider does not issue the `acr` that `step_up.acr_values` asks for: check its ACR to LoA mapping |
