//go:build integration

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cdp "github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// chrome is the path of Chrome or Chromium; the test skips without one,
// but in CI, where it fails.
func chrome(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "headless_shell"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	if os.Getenv("CI") != "" {
		t.Fatal("no Chrome or Chromium: the browser test must run in CI")
	}
	t.Skip("no Chrome or Chromium on this machine")
	return ""
}

// tab is a headless Chrome tab that records CSP violations and the htmx
// attributes hx-csp strips, from the first line of every document, and
// accepts every confirmation.
type tab struct {
	t   *testing.T
	ctx context.Context
}

func newTab(t *testing.T) *tab {
	t.Helper()
	opts := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.ExecPath(chrome(t)), chromedp.IgnoreCertErrors)
	if os.Getenv("CI") != "" {
		opts = append(opts, chromedp.NoSandbox)
	}
	alloc, cancelAlloc := chromedp.NewExecAllocator(context.Background(), opts...)
	t.Cleanup(cancelAlloc)
	ctx, cancel := chromedp.NewContext(alloc)
	t.Cleanup(cancel)
	ctx, cancelTimeout := context.WithTimeout(ctx, 4*time.Minute)
	t.Cleanup(cancelTimeout)
	b := &tab{t: t, ctx: ctx}
	// a confirmation is accepted, as the person would
	if _, err := chromedp.Call(ctx, cdp.AddScriptToEvaluateOnNewDocument, cdp.AddScriptToEvaluateOnNewDocumentParams{Source: `window.cspViolations = []; window.stripped = 0; window.htmxErrors = [];
		window.confirm = () => true;
		document.addEventListener("securitypolicyviolation", e => window.cspViolations.push(e.violatedDirective + " " + e.blockedURI));
		document.addEventListener("htmx:security:strip", () => window.stripped++);
		document.addEventListener("htmx:error", e => window.htmxErrors.push(String(e.detail && e.detail.error)));`}); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *tab) do(actions ...chromedp.Action[chromedp.Void]) {
	b.t.Helper()
	for _, a := range actions {
		ctx, cancel := context.WithTimeout(b.ctx, 30*time.Second)
		_, err := chromedp.Run(ctx, a)
		cancel()
		if err != nil {
			state, _ := chromedp.Run(b.ctx, chromedp.Evaluate[string](`location.href + "\n" + (window.cspViolations || []).join("; ") + "\n" + document.body.innerHTML`))
			b.t.Fatalf("%v; the page: %s", err, state)
		}
	}
}

func (b *tab) eval(expr string) string {
	b.t.Helper()
	v, err := chromedp.Run(b.ctx, chromedp.Evaluate[string](expr))
	if err != nil {
		b.t.Fatalf("%s: %v", expr, err)
	}
	return v
}

// clean: no CSP violation, no attribute stripped, no htmx error on the
// page shown.
func (b *tab) clean(where string) {
	b.t.Helper()
	if v := b.eval(`window.cspViolations.join("; ") + "|" + window.stripped + "|" + window.htmxErrors.join("; ")`); v != "|0|" {
		b.t.Errorf("%s: CSP violations | stripped | htmx errors: %s", where, v)
	}
}

// set focuses a form control, gives it a value and fires input and change,
// as a person.
func (b *tab) set(selector, value string) {
	b.t.Helper()
	b.eval(fmt.Sprintf(`(() => { const e = document.querySelector(%q); e.focus(); e.value = %q;
		e.dispatchEvent(new Event("input", {bubbles: true})); e.dispatchEvent(new Event("change", {bubbles: true})); return ""; })()`, selector, value))
}

// waitFor polls a JavaScript condition; a page navigating meanwhile has
// no context to evaluate in, which is not yet.
func (b *tab) waitFor(cond string, within time.Duration) {
	b.t.Helper()
	var last error
	for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		ok, err := chromedp.Run(b.ctx, chromedp.Evaluate[bool]("!!("+cond+")"))
		if err == nil && ok {
			return
		}
		last = err
	}
	state, _ := chromedp.Run(b.ctx, chromedp.Evaluate[string](`location.href + "\n" + (window.cspViolations || []).join("; ") + "\n" + document.body.innerHTML`))
	b.t.Fatalf("waiting for %s: %v; the page: %s", cond, last, state)
}

// UI-T7: in Chrome, through the real headers, htmx 4 and hx-csp: log in;
// submit a job with a named policy and watch it to the end; write a policy
// in the editor's form, check it in Advanced, submit a prefix with it and
// cancel it while it runs; retry a failed job; create an endpoint from its
// driver's form; no CSP violation anywhere; the job page by keyboard alone.
func TestUIBrowser(t *testing.T) {
	l := setupUI(t)
	c, write := l.seed(t)
	pc := &PolicyCreateCommand{apiOptions: c.opts("json"), File: write("to-dst.json", `{"destinations": [{"endpoint": "dst", "path": "out/obj"}]}`)}
	pc.Args.Name = "to-dst"
	c.must(pc)
	root := l.src
	if err := os.MkdirAll(filepath.Join(root, "many"), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range 400 {
		if err := os.WriteFile(filepath.Join(root, "many", fmt.Sprintf("f%03d", i)), []byte(strings.Repeat("m", 4096)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l.corp.Set("alice", "2", time.Hour)
	b := newTab(t)

	// log in
	b.do(chromedp.Navigate(uiOrigin + "/ui/login/corp?next=/ui/"))
	b.waitFor(`document.querySelector("h1") && document.querySelector("h1").textContent === "Dashboard"`, 30*time.Second)
	b.clean("the dashboard")

	// a job with a named policy, watched to the end
	b.do(chromedp.Navigate(uiOrigin+"/ui/jobs/new"), chromedp.WaitVisible(chromedp.CSS(`#editor-form`)))
	b.set(`select[name="endpoint"]`, "src")
	b.set(`input[name="path"]`, "obj")
	b.set(`select[name="policy"]`, "to-dst")
	b.do(chromedp.Click(chromedp.CSS(`#editor-form button[type="submit"]`)))
	b.waitFor(`location.pathname.startsWith("/ui/jobs/") && location.pathname !== "/ui/jobs/new"`, 20*time.Second)
	b.waitFor(`document.querySelector("#job-live").textContent.includes("SUCCEEDED") && !document.querySelector("#job-live").hasAttribute("hx-trigger")`, time.Minute)
	b.clean("a job watched to the end")

	// the editor: a destination in the form, synchronised to Advanced
	b.do(chromedp.Navigate(uiOrigin+"/ui/jobs/new"), chromedp.WaitVisible(chromedp.CSS(`#editor-form`)))
	b.set(`select[name="endpoint"]`, "src")
	b.set(`input[name="path"]`, "many/")
	b.do(chromedp.Click(chromedp.CSS(`input[name="policy_kind"][value="inline"]`)))
	b.set(`#editor-form-tab select[name="d_endpoint"]`, "dst")
	b.set(`#editor-form-tab input[name="d_path"]`, "many-out/")
	b.waitFor(`document.querySelector("#editor-json-tab textarea").value.includes("many-out/") && document.querySelector("#editor-messages").textContent.includes("The policy is valid.")`, 10*time.Second)
	if focus := b.eval(`document.activeElement.name || ""`); focus != "d_path" {
		t.Errorf("the sync moved the focus to %q", focus)
	}
	b.do(chromedp.Click(chromedp.CSS(`#tab-json`)))
	b.waitFor(`!document.querySelector("#editor-json-tab").hidden && document.querySelector("#editor-form-tab").hidden`, 10*time.Second)
	// JSON that does not parse keeps the text, and the form
	b.set(`#editor-json-tab textarea`, `{"destinations": [`)
	b.waitFor(`document.querySelector("#editor-messages").textContent.includes("does not parse")`, 10*time.Second)
	if v := b.eval(`document.querySelector("#editor-json-tab textarea").value`); v != `{"destinations": [` {
		t.Errorf("the text typed was replaced: %q", v)
	}
	b.set(`#editor-json-tab textarea`, `{"destinations": [{"endpoint": "dst", "path": "many-out/"}]}`)
	b.waitFor(`document.querySelector("#editor-messages").textContent.includes("The policy is valid.")`, 10*time.Second)
	b.clean("the editor")
	b.do(chromedp.Click(chromedp.CSS(`#editor-form button[type="submit"]`)))
	b.waitFor(`location.pathname.startsWith("/ui/jobs/") && location.pathname !== "/ui/jobs/new"`, 20*time.Second)
	jobURL := b.eval(`location.pathname`)

	// cancelled while it runs, after a confirmation
	b.waitFor(`!!document.querySelector('button[hx-post$="/cancel"]')`, 30*time.Second)
	b.do(chromedp.Click(chromedp.CSS(`button[hx-post$="/cancel"]`)))
	b.waitFor(`document.querySelector("#job-live").textContent.includes("CANCELLED")`, 2*time.Minute)
	b.clean("a job cancelled")

	// a failed job, retried
	b.do(chromedp.Navigate(uiOrigin+"/ui/jobs/new"), chromedp.WaitVisible(chromedp.CSS(`#editor-form`)))
	b.set(`select[name="endpoint"]`, "src")
	b.set(`input[name="path"]`, "missing")
	b.set(`select[name="policy"]`, "to-dst")
	b.do(chromedp.Click(chromedp.CSS(`#editor-form button[type="submit"]`)))
	b.waitFor(`location.pathname.startsWith("/ui/jobs/") && location.pathname !== "/ui/jobs/new"`, 20*time.Second)
	failed := b.eval(`location.pathname`)
	b.waitFor(`!!document.querySelector('button[hx-post$="/retry"]')`, time.Minute)

	// the job page by keyboard: the skip link first, then every control,
	// Retry among them, each with a visible focus
	b.do(chromedp.Navigate(uiOrigin + failed))
	b.do(chromedp.WaitVisible(chromedp.CSS(`button[hx-post$="/retry"]`)))
	var reached []string
	for range 40 {
		b.do(chromedp.KeyEvent("\t"))
		reached = append(reached, b.eval(`(() => { const e = document.activeElement;
			if (e === document.body) return "(the page)"; // past the last control
			const s = getComputedStyle(e); const visible = s.outlineStyle !== "none" && s.outlineWidth !== "0px" || s.boxShadow !== "none";
			return (e.textContent || e.name || e.tagName).trim().slice(0, 30) + (visible ? "" : " [no focus ring]"); })()`))
	}
	if reached[0] != "Skip to content" || !strings.Contains(strings.Join(reached, "|"), "|Retry|") {
		t.Errorf("by keyboard: %q", reached)
	}
	for _, r := range reached {
		if strings.HasSuffix(r, "[no focus ring]") {
			t.Errorf("no visible focus on %q", r)
		}
	}
	b.do(chromedp.Click(chromedp.CSS(`button[hx-post$="/retry"]`)))
	b.waitFor(`!document.querySelector('button[hx-post$="/retry"]') || document.querySelector("#job-live").textContent.includes("RUNNING")`, 30*time.Second)
	b.clean("a job retried")

	// an endpoint from its driver's form
	b.do(chromedp.Navigate(uiOrigin+"/ui/endpoints/new"), chromedp.WaitVisible(chromedp.CSS(`select[name="driver"]`)))
	b.set(`select[name="driver"]`, "file")
	b.do(chromedp.Click(chromedp.CSS(`form[action="/ui/endpoints/new"] button`)), chromedp.WaitVisible(chromedp.CSS(`#endpoint-form`)))
	b.set(`#endpoint-form input[name="name"]`, "e-browser")
	b.set(`#endpoint-form input[name="location"]`, "lab-a")
	b.set(`#endpoint-form input[name="c.root"]`, t.TempDir())
	b.do(chromedp.Click(chromedp.CSS(`#endpoint-form button[type="submit"]`)))
	b.waitFor(`location.pathname === "/ui/endpoints/e-browser"`, 20*time.Second)
	b.clean("an endpoint created")
	t.Logf("cancelled %s, retried %s", jobURL, failed)
}
