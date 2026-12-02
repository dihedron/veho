package ui

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDisplayName(t *testing.T) {
	const id = "oidc:https://idp.example#a11ce"
	jwt := func(payload string) string {
		return "h." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".s"
	}
	for _, c := range []struct{ token, want string }{
		{jwt(`{"name": "Alice Liddell", "preferred_username": "alice", "email": "a@example.org"}`), "Alice Liddell"},
		{jwt(`{"name": " ", "preferred_username": "alice"}`), "alice"},
		{jwt(`{"email": "a@example.org"}`), "a@example.org"},
		{jwt(`{"sub": "a11ce"}`), id},
		{jwt(`not json`), id},
		{"h.!!!.s", id},
		{"", id},
		{jwt(`{"name": "` + strings.Repeat("é", 70) + `"}`), strings.Repeat("é", 64) + "…"},
	} {
		if got := displayName(c.token, id); got != c.want {
			t.Errorf("displayName(%q) = %q, want %q", c.token, got, c.want)
		}
	}
}

func TestThemeOf(t *testing.T) {
	for v, want := range map[string]string{"light": "light", "dark": "dark", "": "", "system": "", "evil\"><script>": "", "DARK": ""} {
		r := httptest.NewRequest("GET", "/ui/", nil)
		if v != "" {
			r.AddCookie(&http.Cookie{Name: themeCookie, Value: v})
		}
		if got := themeOf(r); got != want {
			t.Errorf("themeOf(%q) = %q, want %q", v, got, want)
		}
	}
}
