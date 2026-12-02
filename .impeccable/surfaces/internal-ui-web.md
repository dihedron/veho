---
version: 1
slug: "internal-ui-web"
primary_target: "internal/ui/web"
related_targets: []
---

# Surface: the veho Web UI (all pages under /ui/)

Mode: Operate. Audience: operators day to day, application teams occasionally (PRODUCT.md). Task: see what runs and what failed and why, act on jobs, configure endpoints, policies and access. Constraints: copy and wording unchanged; no JS beyond the vendored htmx and app.js; strict CSP with Trusted Types; WCAG 2.2 AA; light and dark, following the system unless the person picks one in the account menu. Must not feel decorative or sparse.

## Direction contract

THESIS: Stripe-dashboard craft for a replication console: quiet panels, precise type, one confident accent, and the job's copies made visible. It refuses the generic admin template (a card around every block, a wrapping link bar, loose padding).

OWN-WORLD: Light: cool grey ground (#f6f8fa), white panels with a hairline border and a 1px-2px soft shadow, navy-ink text (#1a1f36), slate secondary (#697386), one indigo accent (#635bff) for actions, links and the selected nav item; state pills tinted (green, red, amber, blue). Dark: ink ground (#0e1117), raised panels (#161b24), hairlines (#262d3a), text #e6e9f0, accent #8b85ff. System UI sans, tabular figures, mono only for IDs, paths and code.

STORY: An operator lands on the dashboard, reads running, accepted and failed counts in one strip, sees the last failures with their error, opens a job, sees each destination's copy at a glance, retries or cancels; an occasional user submits a job from the obvious primary button.

FIRST VIEWPORT: A fixed 232px left sidebar: the veho mark, the tenant and role switcher, the navigation as icon plus label, the account at the foot. The main column, max 1200px: page title left with the primary action right on one line; the dashboard's summary strip (three counts in one panel divided by hairlines); the failures table below with job, source, copies meter, error, created.

FORM: the category standard (standing exit), chosen after four rounds; seed:1056314e4ead5cd5. Signature move: the copies meter, one segment per destination (copied, running, failed, waiting), in the jobs table, the dashboard and the job page, where each segment is that destination's state.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
