//go:build integration

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/dihedron/veho/test/labtest"
)

// UI-T7: in Chrome, through the real headers, htmx 4 and hx-csp: log in;
// submit a job with a named policy and watch it to the end; write a policy
// in the editor's form, check it in Advanced, submit a prefix of 1500 objects with it and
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
	for i := range 1500 {
		if err := os.WriteFile(filepath.Join(root, "many", fmt.Sprintf("f%04d", i)), []byte(strings.Repeat("m", 4096)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l.corp.Set("alice", "2", time.Hour)
	b := labtest.NewTab(t)

	// log in
	b.Do(chromedp.Navigate(uiOrigin + "/ui/login/corp?next=/ui/"))
	b.WaitFor(`document.querySelector("h1") && document.querySelector("h1").textContent === "Dashboard"`, 30*time.Second)
	b.Clean("the dashboard")

	// a job with a named policy, watched to the end
	b.Do(chromedp.Navigate(uiOrigin+"/ui/jobs/new"), chromedp.WaitVisible(chromedp.CSS(`#editor-form`)))
	b.Set(`select[name="endpoint"]`, "src")
	b.Set(`input[name="path"]`, "obj")
	b.Set(`select[name="policy"]`, "to-dst")
	b.Do(chromedp.Click(chromedp.CSS(`#editor-form button[type="submit"]`)))
	b.WaitFor(`location.pathname.startsWith("/ui/jobs/") && location.pathname !== "/ui/jobs/new"`, 20*time.Second)
	b.WaitFor(`document.querySelector("#job-live").textContent.includes("SUCCEEDED") && !document.querySelector("#job-live").hasAttribute("hx-trigger")`, time.Minute)
	b.Clean("a job watched to the end")

	// the jobs filtered in place, the address kept (a fragment: the CSP's
	// Trusted Types refuse htmx a whole page's scripts)
	b.Do(chromedp.Navigate(uiOrigin+"/ui/jobs"), chromedp.WaitVisible(chromedp.CSS(`#jobs`)))
	b.Set(`select[name="state"]`, "SUCCEEDED")
	b.Do(chromedp.Click(chromedp.CSS(`form.filters button[type="submit"]`)))
	b.WaitFor(`location.search.includes("state=SUCCEEDED") && document.querySelectorAll("#jobs tbody tr").length === 1`, 15*time.Second)
	b.Clean("the jobs filtered")

	// the editor: a destination in the form, synchronised to Advanced
	b.Do(chromedp.Navigate(uiOrigin+"/ui/jobs/new"), chromedp.WaitVisible(chromedp.CSS(`#editor-form`)))
	b.Set(`select[name="endpoint"]`, "src")
	b.Set(`input[name="path"]`, "many/")
	b.Do(chromedp.Click(chromedp.CSS(`input[name="policy_kind"][value="inline"]`)))
	b.Set(`#editor-form-tab select[name="d_endpoint"]`, "dst")
	b.Set(`#editor-form-tab input[name="d_path"]`, "many-out/")
	b.WaitFor(`document.querySelector("#editor-json-tab textarea").value.includes("many-out/") && document.querySelector("#editor-messages").textContent.includes("The policy is valid.")`, 10*time.Second)
	if focus := b.Eval(`document.activeElement.name || ""`); focus != "d_path" {
		t.Errorf("the sync moved the focus to %q", focus)
	}
	b.Do(chromedp.Click(chromedp.CSS(`#tab-json`)))
	b.WaitFor(`!document.querySelector("#editor-json-tab").hidden && document.querySelector("#editor-form-tab").hidden`, 10*time.Second)
	// JSON that does not parse keeps the text, and the form
	b.Set(`#editor-json-tab textarea`, `{"destinations": [`)
	b.WaitFor(`document.querySelector("#editor-messages").textContent.includes("does not parse")`, 10*time.Second)
	if v := b.Eval(`document.querySelector("#editor-json-tab textarea").value`); v != `{"destinations": [` {
		t.Errorf("the text typed was replaced: %q", v)
	}
	b.Set(`#editor-json-tab textarea`, `{"destinations": [{"endpoint": "dst", "path": "many-out/"}]}`)
	b.WaitFor(`document.querySelector("#editor-messages").textContent.includes("The policy is valid.")`, 10*time.Second)
	b.Clean("the editor")
	b.Do(chromedp.Click(chromedp.CSS(`#editor-form button[type="submit"]`)))
	b.WaitFor(`location.pathname.startsWith("/ui/jobs/") && location.pathname !== "/ui/jobs/new"`, 20*time.Second)
	jobURL := b.Eval(`location.pathname`)

	// cancelled while it runs, after a confirmation
	b.WaitFor(`!!document.querySelector('button[hx-post$="/cancel"]') && document.querySelector("#job-live").textContent.includes("/1500")`, 30*time.Second)
	b.Do(chromedp.Click(chromedp.CSS(`button[hx-post$="/cancel"]`)))
	b.WaitFor(`document.querySelector("#job-live").textContent.includes("CANCELLED")`, 2*time.Minute)
	b.Clean("a job cancelled")
	// its transfers paged in place
	b.Do(chromedp.Navigate(uiOrigin + jobURL))
	b.WaitFor(`!!document.querySelector("#transfers a[hx-get]")`, 30*time.Second)
	first := b.Eval(`document.querySelector("#transfers tbody tr td:nth-child(2)").textContent`)
	b.Do(chromedp.Click(chromedp.CSS(`#transfers a[hx-get]`)))
	b.WaitFor(`document.querySelector("#transfers tbody tr td:nth-child(2)").textContent !== `+fmt.Sprintf("%q", first), 15*time.Second)
	b.Clean("the transfers paged")

	// a failed job, retried
	b.Do(chromedp.Navigate(uiOrigin+"/ui/jobs/new"), chromedp.WaitVisible(chromedp.CSS(`#editor-form`)))
	b.Set(`select[name="endpoint"]`, "src")
	b.Set(`input[name="path"]`, "missing")
	b.Set(`select[name="policy"]`, "to-dst")
	b.Do(chromedp.Click(chromedp.CSS(`#editor-form button[type="submit"]`)))
	b.WaitFor(`location.pathname.startsWith("/ui/jobs/") && location.pathname !== "/ui/jobs/new"`, 20*time.Second)
	failed := b.Eval(`location.pathname`)
	b.WaitFor(`!!document.querySelector('button[hx-post$="/retry"]')`, time.Minute)

	// the job page by keyboard: the skip link first, then every control,
	// Retry among them, each with a visible focus
	b.Do(chromedp.Navigate(uiOrigin + failed))
	b.Do(chromedp.WaitVisible(chromedp.CSS(`button[hx-post$="/retry"]`)))
	var reached []string
	for range 40 {
		b.Do(chromedp.KeyEvent("\t"))
		reached = append(reached, b.Eval(`(() => { const e = document.activeElement;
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
	b.Do(chromedp.Click(chromedp.CSS(`button[hx-post$="/retry"]`)))
	b.WaitFor(`!document.querySelector('button[hx-post$="/retry"]') || document.querySelector("#job-live").textContent.includes("RUNNING")`, 30*time.Second)
	b.Clean("a job retried")

	// an endpoint from its driver's form
	b.Do(chromedp.Navigate(uiOrigin+"/ui/endpoints/new"), chromedp.WaitVisible(chromedp.CSS(`select[name="driver"]`)))
	b.Set(`select[name="driver"]`, "file")
	b.Do(chromedp.Click(chromedp.CSS(`form[action="/ui/endpoints/new"] button`)), chromedp.WaitVisible(chromedp.CSS(`#endpoint-form`)))
	b.Set(`#endpoint-form input[name="name"]`, "e-browser")
	b.Set(`#endpoint-form input[name="location"]`, "lab-a")
	b.Set(`#endpoint-form input[name="c.root"]`, t.TempDir())
	b.Do(chromedp.Click(chromedp.CSS(`#endpoint-form button[type="submit"]`)))
	b.WaitFor(`location.pathname === "/ui/endpoints/e-browser"`, 20*time.Second)
	b.Clean("an endpoint created")
	t.Logf("cancelled %s, retried %s", jobURL, failed)
}
