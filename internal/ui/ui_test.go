package ui

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"html/template"
	"io/fs"
	"net/url"
	"strings"
	"testing"
	"time"

	vehov1 "github.com/dihedron/veho/api/veho/v1"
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
	if n != 2 {
		t.Errorf("VERSIONS lists %d files, want htmx.min.js and ext/hx-csp.min.js", n)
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
		content := map[string]any{
			"login":    map[string]any{"Issuers": []string{h}, "Next": h},
			"continue": nil,
			"message":  map[string]string{"Text": h, "RequestID": h},
			"home":     nil,
			"tenant":   map[string]any{"Tenants": []*vehov1.TenantRole{{Tenant: h, Role: h}}, "Next": h},
			"sessions": []sessionRow{{ID: h, Identity: h, Tenant: h, Remote: h, UserAgent: h, Created: time.Now()}},
		}
		for name, tpl := range p.page {
			c, ok := content[name]
			if !ok {
				t.Fatalf("page %s: no test data", name)
			}
			var buf bytes.Buffer
			page := Page{Title: h, CSRF: h, User: h, Tenant: h, Role: h, Nav: []NavItem{{Path: "/ui/", Label: h}}, Redirect: "/ui/" + h, Content: c}
			if err := template.Must(tpl.Clone()).Funcs(bound("n0nce")).ExecuteTemplate(&buf, "layout", page); err != nil {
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
