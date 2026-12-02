package passauth

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestUsername(t *testing.T) {
	for _, ok := range []string{"a", "alice", "a.b-c_d", "0x", strings.Repeat("a", 63)} {
		if err := CheckUsername(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "Alice", ".a", "-a", "a b", "a*", "a)", "a\\", "a\x00", strings.Repeat("a", 64), "é"} {
		if CheckUsername(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPassword(t *testing.T) {
	if CheckPassword(strings.Repeat("x", 11)) == nil || CheckPassword(strings.Repeat("x", 129)) == nil {
		t.Error("the length bounds")
	}
	if err := CheckPassword(strings.Repeat("é", 12)); err != nil {
		t.Errorf("12 characters, 24 bytes: %v", err)
	}
	h, err := Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Errorf("hash %q", h)
	}
	if !Verify(h, "correct horse battery") || Verify(h, "correct horse batterz") || Verify("garbage", "x") || Verify("", "") {
		t.Error("verify")
	}
	h2, _ := Hash("correct horse battery")
	if h2 == h {
		t.Error("no salt")
	}
}

func TestToken(t *testing.T) {
	tok, sum, err := NewToken()
	if err != nil || !strings.HasPrefix(tok, TokenPrefix) || len(sum) != 32 {
		t.Fatalf("%q %d %v", tok, len(sum), err)
	}
	got, ok := ParseToken(tok)
	if !ok || string(got) != string(sum) {
		t.Error("parse")
	}
	for _, bad := range []string{"", TokenPrefix, TokenPrefix + "x", "veho_" + tok[len(TokenPrefix):], tok + "=", tok[:len(tok)-1]} {
		if _, ok := ParseToken(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

// DM-3, DM-5 of veho-deployment-modes.md: at most N checks at once; an
// address over its limit is refused; a username over its limit is slowed,
// never refused.
func TestGate(t *testing.T) {
	g := NewGate(2)
	g.Address = Rate{PerSecond: 0.001, Burst: 3}
	g.Username = Rate{PerSecond: 0.001, Burst: 2}
	g.Slow = 50 * time.Millisecond
	ctx := context.Background()
	fail := func() bool { return false }
	for i := range 3 {
		if _, err := g.Check(ctx, "10.0.0.1", "bob", fail); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := g.Check(ctx, "10.0.0.1", "bob", fail); err != ErrLimited {
		t.Errorf("the address's fourth: %v", err)
	}
	start := time.Now()
	ok, err := g.Check(ctx, "10.0.0.2", "bob", func() bool { return true })
	if err != nil || !ok || time.Since(start) < g.Slow {
		t.Errorf("bob from elsewhere: %v %v, after %v", ok, err, time.Since(start))
	}
	// the semaphore: a third check waits for a slot
	release := make(chan struct{})
	for range 2 {
		go func() { _, _ = g.Check(ctx, "10.0.1.1", "carol", func() bool { <-release; return true }) }()
	}
	time.Sleep(20 * time.Millisecond)
	short, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	if _, err := g.Check(short, "10.0.1.2", "dave", fail); err == nil {
		t.Error("a third check ran beside two")
	}
	close(release)
}

func FuzzParseToken(f *testing.F) {
	tok, _, _ := NewToken()
	f.Add(tok)
	f.Add("vehol_")
	f.Fuzz(func(t *testing.T, s string) {
		if sum, ok := ParseToken(s); ok && len(sum) != 32 {
			t.Errorf("%q: %d bytes", s, len(sum))
		}
	})
}

func FuzzUsername(f *testing.F) {
	f.Add("alice")
	f.Add("a)(uid=*")
	f.Fuzz(func(t *testing.T, s string) {
		if CheckUsername(s) == nil && strings.ContainsAny(s, "*()\\\x00 ") {
			t.Errorf("%q accepted", s)
		}
	})
}

func TestVerifyMalformed(t *testing.T) {
	h, _ := Hash("a password of twelve")
	parts := strings.Split(h, "$")
	for _, bad := range []string{
		strings.Replace(h, "argon2id", "argon2i", 1),
		strings.Replace(h, "m=19456", "m=65536", 1),
		strings.Join(append(append([]string{}, parts[:4]...), "!!", parts[5]), "$"),
		strings.Join(append(append([]string{}, parts[:4]...), "c2FsdA", parts[5]), "$"),
		strings.Join(append(append([]string{}, parts[:5]...), "!!"), "$"),
		strings.Join(append(append([]string{}, parts[:5]...), "a2V5"), "$"),
	} {
		if Verify(bad, "a password of twelve") {
			t.Errorf("%q verified", bad)
		}
	}
	if VerifyUnknown("x") {
		t.Error("an unknown user verified")
	}
}

// a check waiting out the username's delay, or a slot, ends with its context
func TestGateCancel(t *testing.T) {
	g := NewGate(1)
	g.Username = Rate{PerSecond: 0.001, Burst: 1}
	g.Slow = time.Hour
	ctx := context.Background()
	if _, err := g.Check(ctx, "a", "eve", func() bool { return false }); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, err := g.Check(short, "a", "eve", func() bool { return true }); err == nil {
		t.Error("the delay outlived the context")
	}
}
