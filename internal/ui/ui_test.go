package ui

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"github.com/dihedron/veho/internal/authz"
	"html/template"
	"io/fs"
	"net/url"
	"strings"
	"testing"
	"time"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// UI-T2: every vendored file has the SHA-256 that VERSIONS records, so an
// upgrade is a reviewed change of both.
func TestVendored(t *testing.T) {
	versions, err := webFS.ReadFile("web/static/VERSIONS")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for sc := bufio.NewScanner(bytes.NewReader(versions)); sc.Scan(); {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 4 {
			t.Fatalf("VERSIONS: %q is not name version path sha256", line)
		}
		data, err := fs.ReadFile(webFS, "web/static/"+f[2])
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != f[3] {
			t.Errorf("%s: SHA-256 differs from VERSIONS", f[2])
		}
		n++
	}
	if n != 4 {
		t.Errorf("VERSIONS lists %d files, want htmx.min.js, ext/hx-csp.min.js and JetBrains Mono's two subsets", n)
	}
}

// hostile are values a page may show that try to break out of it.
var hostile = []string{`<script>alert(1)</script>`, `"><img src=x onerror=alert(1)>`, `javascript:alert(1)`, "\u202e\u0000'\"`", `{{.}}`}

// UI-T1: every page renders with hostile data, escaped.
func TestTemplatesEscape(t *testing.T) {
	p, err := parse()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hostile {
		escaped(t, p, h)
	}
}

// FuzzTemplatesEscape is UI-T1 over any string.
func FuzzTemplatesEscape(f *testing.F) {
	p, err := parse()
	if err != nil {
		f.Fatal(err)
	}
	for _, h := range hostile {
		f.Add(h)
	}
	f.Fuzz(func(t *testing.T, h string) {
		escaped(t, p, h)
	})
}

// escaped renders every page with h in every string and checks that no
// markup of h survives.
func escaped(t *testing.T, p *pages, h string) {
	t.Helper()
	content := map[string]any{
		"login":       map[string]any{"Issuers": []string{h}, "Next": h},
		"continue":    nil,
		"login-local": map[string]string{"Next": h, "PreLogin": h, "Error": h},
		"password":    nil,
		"localusers":  localUsersPage{Users: []*vehov1.LocalUser{{Username: h, MustChange: true}, {Username: h, Disabled: true}}, Me: h},
		"message":     map[string]string{"Text": h, "RequestID": h},
		"dashboard": dashboard{Running: count{N: 2, More: true}, Failures: []*vehov1.Job{hostileJob(h, false)},
			Unreachable: []endpointProblem{{Name: h, Problem: h}}},
		"jobs":     jobsPage{Jobs: []*vehov1.Job{hostileJob(h, true)}, Filter: jobFilter{State: h, Source: h, Label: h, Since: h}, Next: "/ui/jobs?cursor=" + h, States: jobStates},
		"policies": []*vehov1.Policy{{Name: h, Version: 1}},
		"policy": policyPage{Policy: &vehov1.Policy{Name: h, Version: 2}, Latest: 3, Versions: []int32{3, 2, 1}, Document: h,
			Grants: []*vehov1.Grant{{Grantee: h, Permission: h}, {}}},
		"policy-edit": policyEditPage{Name: h, Editor: editor{Tab: "form", JSON: h, JSONError: h, FormError: h, Problem: h, Unknown: []string{h}, Endpoints: []string{h},
			Form: policyForm{Destinations: []destRow{{Endpoint: h, Path: h}}, MinCopies: h, Spread: []spreadRow{{Level: h, MinDistinct: h}},
				OnSatisfied: h, Verify: h, Overwrite: h, Deadline: h, RetryInitial: h, RetryMax: h, Errors: map[string]string{h: h}}}},
		"endpoints": endpointsPage{Admin: true, Endpoints: []endpointRow{{Endpoint: &vehov1.Endpoint{Name: h, Driver: h, Location: h}, Check: h}}},
		"endpoint": endpointPage{Admin: true, Endpoint: &vehov1.Endpoint{Name: h, Driver: h, Location: h, CredentialRef: h}, Config: h,
			Checks: []*vehov1.EndpointCheck{{State: h, Error: h, Nodes: []*vehov1.NodeCheck{{Node: h, Region: h, Results: []*vehov1.FlowResult{{Purpose: h, Host: h, Address: h, Status: h, Reason: h}}}}}}},
		"endpoint-edit": endpointForm{Name: h, Driver: h, Location: h, CredentialRef: h, New: true, Drivers: []string{h},
			Fields: []configField{{Name: h, Kind: "enum", Options: []string{h}, Value: h, Description: h}, {Name: h, Kind: "json", Value: h}, {Name: h, Kind: "integer", Value: h}}},
		"secrets":      []*vehov1.Secret{{Name: h, Version: 1}},
		"webhooks":     webhooksPage{Webhooks: []*vehov1.Webhook{{Name: h, Url: h, Events: []string{h}, DisabledReason: h}}, Events: []string{h}},
		"webhook":      webhookPage{Webhook: &vehov1.Webhook{Name: h, Url: h, Events: []string{h}, DisabledReason: h}, Events: []string{h}},
		"accounts":     accountsPage{Accounts: []*vehov1.ServiceAccount{{Name: h, Role: h, State: h}}, Roles: []string{h}},
		"account":      accountPage{Account: &vehov1.ServiceAccount{Name: h, Role: h, State: "active"}, Keys: []*vehov1.ApiKey{{Id: h, ServiceAccount: h}}},
		"entitlements": entitlementsPage{Entitlements: []*vehov1.Entitlement{{Id: h, Kind: h, Issuer: h, Subject: h, Group: h, Roles: []string{h}}}, Issuers: []string{h}, Roles: []string{h}},
		"settings":     &vehov1.TenantSettings{InlinePolicies: h},
		"roles":        []*vehov1.Role{{Name: h, Permissions: []string{h}}},
		"role": roleForm{Name: h, Editable: true, Tables: []permTable{{Entity: h, Locked: true, Rows: []permRow{
			{Action: h, Field: h, Selected: h, Rungs: []rung{{Value: h, Label: h, OK: true, Checked: true}, {Label: h}}},
			{Action: h, Field: h, Selected: h, Locked: true, Rungs: []rung{{Value: h, Label: h, OK: true}}}}}}},
		"tenants":      []*vehov1.Tenant{{Id: h, Name: h, State: h}},
		"tenant-admin": &vehov1.Tenant{Id: h, Name: h, State: h, Quotas: &vehov1.Quotas{MaxDestinations: 3, MinRetryInitial: durationpb.New(time.Second)}, Settings: &vehov1.TenantSettings{InlinePolicies: h}},
		"submit": submitPage{Editor: editor{Tab: "form", JSON: h, JSONError: h, FormError: h, Problem: h, Unknown: []string{h}, Endpoints: []string{h},
			Form: policyForm{Destinations: []destRow{{Endpoint: h, Path: h}}, MinCopies: h, Spread: []spreadRow{{Level: h, MinDistinct: h}},
				OnSatisfied: h, Verify: h, Overwrite: h, Deadline: h, RetryInitial: h, RetryMax: h, Errors: map[string]string{h: h}}}, Endpoints: []*vehov1.Endpoint{{Name: h, Driver: h}}, Policies: []*vehov1.Policy{{Name: h, Version: 2}},
			Form: url.Values{"endpoint": {h}, "path": {h}, "policy": {h}, "document": {h}, "labels": {h}, "platforms": {h}, "ref_name": {h}}, Key: h},
		"job": jobPage{Live: liveJob{Job: hostileJob(h, true), Operate: true, ETag: h, Poll: true}, Filter: transferFilter{Destination: h, State: h, Written: h},
			Transfers: []*vehov1.Transfer{{Id: h, Endpoint: h, Path: h, State: h, Object: h, Skipped: h, LastError: &vehov1.Problem{Code: h, Message: h}}},
			Objects:   []*vehov1.Object{{Key: h, Version: h, ContentType: h, Sha256: h, Digest: h}}, NextTransfers: "/ui/?" + h, NextObjects: "/ui/?" + h},
		"tenant":   map[string]any{"Choices": []choice{{h, h}}, "Current": choice{h, h}, "Next": h},
		"sessions": sessionsList{All: true, Sessions: []sessionRow{{ID: h, Identity: h, Tenant: h, Remote: h, UserAgent: h, Created: time.Now()}}},
	}
	for name, tpl := range p.page {
		c, ok := content[name]
		if !ok {
			t.Fatalf("page %s: no test data", name)
		}
		var buf bytes.Buffer
		page := Page{Title: h, CSRF: h, User: h, Tenant: h, Role: h, Nav: []NavItem{{Path: "/ui/", Label: h}}, Redirect: "/ui/" + h, Content: c}
		if err := template.Must(tpl.Clone()).Funcs(bound("n0nce", "")).ExecuteTemplate(&buf, "layout", page); err != nil {
			t.Fatalf("page %s: %v", name, err)
		}
		out := buf.String()
		for _, bad := range []string{"<script>alert", "<img src=x", `href="javascript:`} {
			if strings.Contains(out, bad) {
				t.Errorf("page %s with %q: %q unescaped", name, h, bad)
			}
		}
		if strings.Count(out, "<script ") != 3 || strings.Count(out, `nonce="n0nce"></script>`) != 3 {
			t.Errorf("page %s: want the three scripts, with the nonce", name)
		}
	}
	for _, oob := range []bool{false, true} {
		e := editor{Tab: "json", JSON: h, JSONError: h, Problem: h, Unknown: []string{h}, Endpoints: []string{h}, OOB: oob,
			Form: policyForm{Destinations: []destRow{{Endpoint: h, Path: h}}, Errors: map[string]string{h: h}}}
		var buf bytes.Buffer
		if err := template.Must(p.fragment.Clone()).Funcs(bound("n0nce", "")).ExecuteTemplate(&buf, "policy-editor-sync", e); err != nil {
			t.Fatal(err)
		}
		if out := buf.String(); strings.Contains(out, "<script>alert") || strings.Contains(out, "<img src=x") || strings.Contains(out, `hx-swap-oob`) != oob {
			t.Errorf("the editor's sync with %q, oob %v: %s", h, oob, out)
		}
	}
}

// hostileJob is a job whose every string is h.
func hostileJob(h string, running bool) *vehov1.Job {
	p := &vehov1.Problem{Code: h, Message: h}
	j := &vehov1.Job{Id: h, State: h, Source: &vehov1.Source{Endpoint: h, Path: h, Pinned: h, Version: h, Format: h, Objects: 3,
		Oci: &vehov1.OCIOptions{Platforms: []string{h}, Referrers: h, RefName: h}},
		PolicyRef: &vehov1.PolicyRef{Name: h}, Labels: map[string]string{h: h}, LastError: p, Copies: &vehov1.Copies{Done: 1, Total: 2},
		CreatedAt: timestamppb.Now(), Progress: 0.5,
		Destinations: []*vehov1.Destination{{Endpoint: h, Path: h, State: h, Position: map[string]string{h: h}, LastError: p,
			Objects: &vehov1.Objects{Done: 1, Total: 3}, BytesDone: 1 << 20, BytesTotal: 3 << 20}}}
	if !running {
		j.SettledAt = timestamppb.Now()
	}
	return j
}

// UI-T5, the page's half: a job's live part polls with its ETag while the
// job is not settled, and stops when it is; it offers Cancel to an
// operator while the job runs. Cancel to an operator while it runs.
func TestJobLive(t *testing.T) {
	p, err := parse()
	if err != nil {
		t.Fatal(err)
	}
	for _, running := range []bool{true, false} {
		j := hostileJob("x", running)
		if j.State = "FAILED"; running {
			j.State = "RUNNING"
		}
		var buf bytes.Buffer
		if err := template.Must(p.fragment.Clone()).Funcs(bound("n0nce", "")).ExecuteTemplate(&buf, "job-live", live(j)); err != nil {
			t.Fatal(err)
		}
		out := buf.String()
		for _, operate := range []bool{true, false} {
			l := live(j)
			l.Operate = operate
			var buf bytes.Buffer
			if err := template.Must(p.fragment.Clone()).Funcs(bound("n0nce", "")).ExecuteTemplate(&buf, "job-live", l); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(buf.String(), `hx-post="/ui/jobs/x/cancel"`); got != (operate && running) {
				t.Errorf("running %v, operate %v: cancel offered %v", running, operate, got)
			}
			if got := strings.Contains(buf.String(), `hx-post="/ui/jobs/x/retry"`); got != (operate && !running) {
				t.Errorf("running %v, operate %v: retry offered %v", running, operate, got)
			}
		}
		polls := strings.Contains(out, `hx-trigger="every 2s"`) && strings.Contains(out, `data-etag="`+template.HTMLEscapeString(vehov1.ETag(j))+`"`)
		if polls != running {
			t.Errorf("running %v: polls %v: %s", running, polls, out)
		}
	}
}

// AU-4: a destination is a path under /ui/, or the home page.
func TestDestination(t *testing.T) {
	for in, want := range map[string]string{
		"/ui/jobs?state=FAILED":    "/ui/jobs?state=FAILED",
		"/ui/":                     "/ui/",
		"":                         "/ui/",
		"https://evil.example/ui/": "/ui/",
		"//evil.example/ui/":       "/ui/",
		"/ui//evil.example":        "/ui/",
		"/ui/\\evil":               "/ui/",
		"/ui/../v1/jobs":           "/ui/",
		"/ui/\x00":                 "/ui/",
		"/v1/jobs":                 "/ui/",
		"javascript:alert(1)":      "/ui/",
	} {
		if got := destination(in); got != want {
			t.Errorf("destination(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzDestination(f *testing.F) {
	for _, s := range []string{"/ui/", "/ui/jobs", "//x", "/ui/%2e%2e/", "https://x/ui/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		d := destination(s)
		u, err := url.Parse(d)
		if err != nil || u.Scheme != "" || u.Host != "" || !strings.HasPrefix(d, "/ui/") || strings.Contains(d, "//") {
			t.Fatalf("destination(%q) = %q", s, d)
		}
	})
}

// The login cookie opens with its key only, untampered and unexpired.
func TestLoginCookie(t *testing.T) {
	key, other := bytes.Repeat([]byte("k"), 32), bytes.Repeat([]byte("o"), 32)
	now := time.Now()
	l := login{Issuer: "corp", State: "s", Nonce: "n", Verifier: "v", Dest: "/ui/", Expires: now.Add(time.Minute).Unix()}
	sealed, err := sealLogin(key, l)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := openLogin(key, sealed, now); err != nil || got != l {
		t.Fatalf("open: %v, %v", got, err)
	}
	if _, err := openLogin(other, sealed, now); err == nil {
		t.Error("opened with another key")
	}
	if _, err := openLogin(key, sealed, now.Add(2*time.Minute)); err == nil {
		t.Error("opened after its expiry")
	}
	b := []byte(sealed)
	b[len(b)/2] ^= 1
	if _, err := openLogin(key, string(b), now); err == nil {
		t.Error("opened tampered")
	}
}

func FuzzLoginCookie(f *testing.F) {
	key := bytes.Repeat([]byte("k"), 32)
	want := login{Issuer: "corp", Expires: 1 << 40}
	sealed, _ := sealLogin(key, want)
	f.Add(sealed)
	f.Add("")
	// each fuzzing process seals its own seed: what opens is a seed
	f.Fuzz(func(t *testing.T, s string) {
		l, err := openLogin(key, s, time.Now())
		if err == nil && l != want {
			t.Fatalf("a forged cookie opened: %q: %+v", s, l)
		}
	})
}

// The CSRF token depends on the cookie, and is not the cookie.
func TestCSRFToken(t *testing.T) {
	a, b := csrfToken("cookie-a"), csrfToken("cookie-b")
	if a == b || a != csrfToken("cookie-a") || strings.Contains(a, "cookie") || len(a) != 64 {
		t.Errorf("csrf tokens %q, %q", a, b)
	}
}

// The role page's tables: one per tenant entity, job first, the platform's
// left out, every rung of the ladder present and the unsupported greyed.
func TestRoleMatrix(t *testing.T) {
	author, _ := authz.Builtin(authz.TenantAdmin)
	ts := matrix(authz.Role{Perms: map[string]authz.Scope{"job.cancel": authz.Own}}, author)
	if len(ts) == 0 || ts[0].Entity != "job" {
		t.Fatalf("first table: %+v", ts)
	}
	seen := map[string]bool{}
	for _, tb := range ts {
		seen[tb.Entity] = true
		for _, r := range tb.Rows {
			if len(r.Rungs) != 4 || !r.Rungs[0].OK {
				t.Errorf("%s.%s: rungs %+v", tb.Entity, r.Action, r.Rungs)
			}
			if tb.Entity == "job" && r.Action == "cancel" && (r.Rungs[2].OK || !r.Rungs[1].Checked) {
				t.Errorf("job.cancel: granted is no rung of it, own is held: %+v", r.Rungs)
			}
		}
	}
	if seen["tenant"] || seen["location"] || !seen["managedaccess"] {
		t.Errorf("entities: %v", seen)
	}
	b := balance(ts, 3)
	if len(b) != len(ts) || b[0].Entity != "job" {
		t.Errorf("balance changed the set or the lead: %d", len(b))
	}
}
