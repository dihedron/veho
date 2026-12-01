package labtest

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	cdp "github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// Chrome is the path of Chrome or Chromium; the test skips without one,
// but in CI, where it fails.
func Chrome(t *testing.T) string {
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

// Tab is a headless Chrome tab that records CSP violations and the htmx
// attributes hx-csp strips, from the first line of every document, and
// accepts every confirmation.
type Tab struct {
	t   *testing.T
	ctx context.Context
}

func NewTab(t *testing.T) *Tab {
	t.Helper()
	opts := append(chromedp.DefaultExecAllocatorOptions[:], chromedp.ExecPath(Chrome(t)), chromedp.IgnoreCertErrors)
	if os.Getenv("CI") != "" {
		opts = append(opts, chromedp.NoSandbox)
	}
	alloc, cancelAlloc := chromedp.NewExecAllocator(context.Background(), opts...)
	t.Cleanup(cancelAlloc)
	ctx, cancel := chromedp.NewContext(alloc)
	t.Cleanup(cancel)
	ctx, cancelTimeout := context.WithTimeout(ctx, 4*time.Minute)
	t.Cleanup(cancelTimeout)
	b := &Tab{t: t, ctx: ctx}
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

func (b *Tab) Do(actions ...chromedp.Action[chromedp.Void]) {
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

func (b *Tab) Eval(expr string) string {
	b.t.Helper()
	v, err := chromedp.Run(b.ctx, chromedp.Evaluate[string](expr))
	if err != nil {
		b.t.Fatalf("%s: %v", expr, err)
	}
	return v
}

// Clean: no CSP violation, no attribute stripped, no htmx error on the
// page shown.
func (b *Tab) Clean(where string) {
	b.t.Helper()
	if v := b.Eval(`window.cspViolations.join("; ") + "|" + window.stripped + "|" + window.htmxErrors.join("; ")`); v != "|0|" {
		b.t.Errorf("%s: CSP violations | stripped | htmx errors: %s", where, v)
	}
}

// Set focuses a form control, gives it a value and fires input and change,
// as a person.
func (b *Tab) Set(selector, value string) {
	b.t.Helper()
	b.Eval(fmt.Sprintf(`(() => { const e = document.querySelector(%q); e.focus(); e.value = %q;
		e.dispatchEvent(new Event("input", {bubbles: true})); e.dispatchEvent(new Event("change", {bubbles: true})); return ""; })()`, selector, value))
}

// WaitFor polls a JavaScript condition; a page navigating meanwhile has
// no context to evaluate in, which is not yet.
func (b *Tab) WaitFor(cond string, within time.Duration) {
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
