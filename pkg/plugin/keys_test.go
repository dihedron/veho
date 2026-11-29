package plugin

import (
	"path"
	"strings"
	"testing"
)

// MO-T1: the keys a source returns are refused unless relative and clean.
func TestValidKey(t *testing.T) {
	for _, k := range []string{"a", "a/b.txt", "blobs/sha256/" + strings.Repeat("0", 64), "index.json", "é/ü", ".hidden/x", "a..b"} {
		if err := ValidKey(k); err != nil {
			t.Errorf("%q: %v", k, err)
		}
	}
	for _, k := range []string{"", "/a", "a/", "a//b", "./a", "a/./b", "../a", "a/../b", "a/..", "a\\b", "a\x00b", "a\nb", "a\x7fb",
		strings.Repeat("a", MaxKey+1), "\xff"} {
		if ValidKey(k) == nil {
			t.Errorf("%q accepted", k)
		}
	}
}

func TestJoin(t *testing.T) {
	for _, c := range [][3]string{
		{"base", "", "base"},
		{"backup/", "a/b", "backup/a/b"},
		{"backup", "a/b", "backup/a/b"},
		{"repo:1.27", "blobs/sha256/ab", "repo:1.27/blobs/sha256/ab"},
		{"", "a", "a"},
	} {
		if got := Join(c[0], c[1]); got != c[2] {
			t.Errorf("Join(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

// MO-T1, fuzzed: a key ValidKey keeps never leaves its base once joined.
func FuzzValidKey(f *testing.F) {
	for _, k := range []string{"a/b", "../x", "a/../../b", "/etc/passwd", "a\\..\\b", "a/./b", "x"} {
		f.Add("data/base", k)
	}
	f.Fuzz(func(t *testing.T, base, key string) {
		if ValidKey(key) != nil || ValidKey(base) != nil {
			return
		}
		joined := path.Clean(Join(base, key))
		if joined != Join(base, key) || !strings.HasPrefix(joined, base+"/") {
			t.Fatalf("%q under %q gives %q", key, base, joined)
		}
	})
}
