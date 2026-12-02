//go:build acceptance

package acceptance

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // TOTP (RFC 6238) is HMAC-SHA1, as Keycloak's default
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/dihedron/veho/test/labtest"
)

// kcUser is a Keycloak user of the lab (lab.sh keycloak up): its ID (the
// OIDC subject), password and TOTP secret.
type kcUser struct{ name, id, password, totp string }

func keycloak(t *testing.T, name string) kcUser {
	t.Helper()
	if os.Getenv("VEHO_TEST_KC_ISSUER") == "" {
		t.Skip("no Keycloak: test/lab/lab.sh keycloak up, then lab.sh acceptance")
	}
	f := strings.Fields(os.Getenv("VEHO_TEST_KC_" + strings.ToUpper(name)))
	if len(f) != 3 {
		t.Fatalf("VEHO_TEST_KC_%s: want id password totp", strings.ToUpper(name))
	}
	return kcUser{name: name, id: f[0], password: f[1], totp: f[2]}
}

// code is the user's TOTP now (RFC 6238: SHA-1, 6 digits, 30 s), its key
// the secret's bytes, as Keycloak's.
func (u kcUser) code() string {
	m := hmac.New(sha1.New, []byte(u.totp))
	_ = binary.Write(m, binary.BigEndian, uint64(time.Now().Unix()/30)) //nolint:gosec // a positive time
	h := m.Sum(nil)
	o := h[len(h)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[o:o+4])&0x7fffffff)%1_000_000)
}

// signIn answers Keycloak's pages until the browser is back on a page of
// veho's under back, past its login and callback: the login form, the
// one-time code (step-up), a device's confirmation.
func signIn(t *testing.T, b *labtest.Tab, u kcUser, back string) {
	t.Helper()
	home := fmt.Sprintf(`(location.href.startsWith(%q) && !location.pathname.startsWith("/ui/login") && !location.pathname.startsWith("/ui/callback"))`, back)
	for range 6 {
		b.WaitFor(home+` || document.querySelector("#username, #password, #otp, #kc-login, #device-user-code")`, 30*time.Second)
		switch {
		case b.Eval(`String(`+home+`)`) == "true":
			return
		case b.Eval(`String(!!document.querySelector("#password"))`) == "true": // a re-authentication names the user already
			if b.Eval(`String(!!document.querySelector("#username"))`) == "true" {
				b.Set("#username", u.name)
			}
			b.Set("#password", u.password)
		case b.Eval(`String(!!document.querySelector("#otp"))`) == "true":
			b.Set("#otp", u.code())
		}
		t.Logf("%s: %s", u.name, b.Eval(`location.pathname + " (" + document.title + "): " + [...document.querySelectorAll("input:not([type=hidden])")].map(e => e.name || e.id).join(",")`))
		before := b.Eval(`location.href + document.title`)
		b.Do(chromedp.Click(chromedp.CSS(`#kc-login, input[type="submit"], button[type="submit"]`)))
		b.WaitFor(`location.href + document.title !== `+fmt.Sprintf("%q", before), 30*time.Second)
	}
	t.Fatalf("not back on %s: %s", back, b.Eval(`location.href`))
}

// UI-T8 and AU-T8 against Keycloak: a person signs in on veho-a1's UI and
// uses the same session on veho-c1, veho-a1 killed in between; a sensitive
// change asks for the one-time code (step-up), then succeeds; signing out
// ends the session at Keycloak; Keycloak's back-channel logout ends another.
func TestUIKeycloak(t *testing.T) {
	alice, bob := keycloak(t, "alice"), keycloak(t, "bob")
	l := labtest.New(t)
	tn := l.Tenant()
	issuer := os.Getenv("VEHO_TEST_KC_ISSUER")
	for _, e := range []struct{ id, role string }{{alice.id, "tenant-admin"}, {bob.id, "reader"}} {
		l.Bootstrap("entitlement", "--kind", "oidc", "--issuer", issuer, "--subject", e.id, "--tenant", tn.Name, "--role", e.role)
	}
	a1, c1 := l.URL("veho-a1"), l.URL("veho-c1")
	sessions := func() int {
		var n int
		if err := l.DB().QueryRow(context.Background(), "select count(*) from veho.ui_sessions where identity = $1", "oidc:"+issuer+"#"+alice.id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := sessions() // of earlier runs, until they expire
	b := labtest.NewTab(t)
	b.Do(chromedp.Navigate(a1 + "/ui/login/lab?next=/ui/"))
	signIn(t, b, alice, a1+"/ui/")
	enter(t, b, tn.Name, "Dashboard")
	if got := b.Eval(`document.querySelector(".tenant strong").textContent`); got != tn.Name {
		t.Fatalf("the tenant: %q", got)
	}
	b.Clean("the dashboard on veho-a1")

	// the same session on veho-c1, then with veho-a1 killed
	b.Do(chromedp.Navigate(c1 + "/ui/jobs"))
	b.WaitFor(`document.querySelector("h1") && document.querySelector("h1").textContent === "Jobs"`, 30*time.Second)
	l.Kill("veho-a1", true)
	t.Cleanup(func() { l.Start("veho-a1") })
	b.Do(chromedp.Navigate(c1 + "/ui/settings"))
	b.WaitFor(`!!document.querySelector('select[name="inline_policies"]')`, 30*time.Second)

	// step-up: a change of the settings asks for the one-time code first
	b.Set(`select[name="inline_policies"]`, "none")
	b.Do(chromedp.Click(chromedp.CSS(`form[action="/ui/settings"] button[type="submit"]`)))
	b.WaitFor(`location.href.startsWith(`+fmt.Sprintf("%q", issuer)+`)`, 30*time.Second) // sent to Keycloak, acr 2
	signIn(t, b, alice, c1+"/ui/settings")
	b.WaitFor(`!!document.querySelector('select[name="inline_policies"]')`, 30*time.Second)
	b.Set(`select[name="inline_policies"]`, "none")
	b.Do(chromedp.Click(chromedp.CSS(`form[action="/ui/settings"] button[type="submit"]`)))
	b.WaitFor(`document.querySelector('select[name="inline_policies"] option[selected]') && document.querySelector('select[name="inline_policies"] option[selected]').textContent === "none"`, 30*time.Second)
	b.Clean("the settings after the step-up")
	if n := sessions(); n != before+1 {
		t.Errorf("alice's sessions after the step-up: %d, %d before the login", n, before)
	}
	l.Start("veho-a1")

	// sign out: the session and Keycloak's end
	b.Do(chromedp.Navigate(c1 + "/ui/"))
	b.WaitFor(`!!document.querySelector('button[hx-post="/ui/logout"]')`, 30*time.Second)
	b.Eval(`(() => { document.querySelector('button[hx-post="/ui/logout"]').click(); return ""; })()`)
	// Keycloak's session ends too: back at /ui/login (a choice, when the lab's
	// directory is up too), Keycloak asks for the password again (it may
	// first ask to confirm the logout)
	b.WaitFor(`!!document.querySelector("#username, #kc-logout, a[href^='/ui/login/lab']")`, 30*time.Second)
	if b.Eval(`String(!!document.querySelector("#kc-logout"))`) == "true" {
		b.Do(chromedp.Click(chromedp.CSS("#kc-logout")))
		b.WaitFor(`!!document.querySelector("#username, a[href^='/ui/login/lab']")`, 30*time.Second)
	}
	if b.Eval(`String(!!document.querySelector("a[href^='/ui/login/lab']"))`) == "true" {
		b.Do(chromedp.Click(chromedp.CSS(`a[href^="/ui/login/lab"]`)))
		b.WaitFor(`!!document.querySelector("#username")`, 30*time.Second)
	}
	if n := sessions(); n != before {
		t.Errorf("alice's sessions after signing out: %d, %d before the login", n, before)
	}

	// back-channel logout: Keycloak ends bob's sessions, veho's with them
	bb := labtest.NewTab(t)
	bb.Do(chromedp.Navigate(a1 + "/ui/login/lab?next=/ui/"))
	signIn(t, bb, bob, a1+"/ui/")
	enter(t, bb, tn.Name, "Dashboard")
	// bob signs out at Keycloak itself: Keycloak tells veho-web (to veho-b1)
	bb.Do(chromedp.Navigate(issuer + "/protocol/openid-connect/logout"))
	bb.WaitFor(`!!document.querySelector("#kc-logout")`, 30*time.Second)
	bb.Do(chromedp.Click(chromedp.CSS("#kc-logout")))
	bb.WaitFor(`!document.querySelector("#kc-logout")`, 30*time.Second)
	bb.Do(chromedp.Navigate(a1 + "/ui/jobs"))
	bb.WaitFor(`location.pathname === "/ui/login" || !!document.querySelector("#username")`, 30*time.Second)
}

// enter waits for the page after a login, choosing tenant when veho asks
// (the users keep their entitlements of earlier runs), then for want's h1.
func enter(t *testing.T, b *labtest.Tab, tenant, want string) {
	t.Helper()
	b.WaitFor(`location.pathname === "/ui/tenant" || (document.querySelector("h1") && document.querySelector("h1").textContent === `+fmt.Sprintf("%q", want)+`)`, 30*time.Second)
	if b.Eval(`location.pathname`) == "/ui/tenant" {
		// a choice is a tenant and a role: the first of the tenant's
		b.Do(chromedp.Click(chromedp.CSS(`input[name="choice"][value^=`+fmt.Sprintf("%q", tenant+"/")+`]`)), chromedp.Click(chromedp.CSS(`form[hx-post="/ui/tenant"] button[type="submit"]`)))
	}
	b.WaitFor(`document.querySelector("h1") && document.querySelector("h1").textContent === `+fmt.Sprintf("%q", want), 30*time.Second)
}

// AU-T17 against Keycloak: the CLI's device login, approved in a browser,
// then a call with the cached token, and the WhoAmI it gives.
func TestCLIKeycloak(t *testing.T) {
	carol := keycloak(t, "carol")
	l := labtest.New(t)
	tn := l.Tenant()
	issuer := os.Getenv("VEHO_TEST_KC_ISSUER")
	l.Bootstrap("entitlement", "--kind", "oidc", "--issuer", issuer, "--subject", carol.id, "--tenant", tn.Name, "--role", "reader")
	env := append(os.Environ(), "XDG_CONFIG_HOME="+t.TempDir(), "VEHO_API_URL="+l.URL("veho-b1"), "VEHO_CA_FILE="+os.Getenv("VEHO_TEST_LAB_CA"),
		"VEHO_IDP_CA_FILE="+os.Getenv("VEHO_TEST_LAB_CA"), "VEHO_TENANT="+tn.Name, "VEHO_TOKEN=")
	login := exec.Command(l.Veho(), "auth", "login", "--device") //nolint:gosec // the lab's build
	login.Env = env
	stderr, _ := login.StderrPipe()
	var stdout bytes.Buffer
	login.Stdout = &stdout
	if err := login.Start(); err != nil {
		t.Fatal(err)
	}
	open := regexp.MustCompile(`open (https://\S+) and enter the code (\S+)`)
	sc := bufio.NewScanner(stderr)
	var verify string
	var said []string
	for sc.Scan() {
		said = append(said, sc.Text())
		if m := open.FindStringSubmatch(sc.Text()); m != nil {
			verify = m[1]
			break
		}
	}
	go func() { _, _ = io.Copy(io.Discard, stderr) }()
	if verify == "" {
		_ = login.Wait()
		t.Fatalf("no verification URL from veho auth login --device: %s", strings.Join(said, "\n"))
	}
	b := labtest.NewTab(t)
	b.Do(chromedp.Navigate(verify))
	signIn(t, b, carol, os.Getenv("VEHO_TEST_KC_ISSUER")+"/device/status") // Keycloak's page of success
	if err := login.Wait(); err != nil {
		t.Fatalf("veho auth login --device: %v (%s)", err, stdout.String())
	}
	who := exec.Command(l.Veho(), "auth", "status", "-F", "json") //nolint:gosec // the lab's build
	who.Env = env
	out, err := who.CombinedOutput()
	if err != nil || !strings.Contains(string(out), carol.id) || !strings.Contains(string(out), tn.Name) {
		t.Errorf("veho auth status: %v %s", err, out)
	}
}
