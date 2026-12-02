// Package passauth is what sign-in by password shares, for local users and
// LDAP (.specs/veho-deployment-modes.md §4, §5): the username's form, the
// local users' Argon2id hashes, the access tokens, and the gate that bounds
// the checks at once and per address and username.
package passauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dihedron/veho/internal/ratelimit"
	"golang.org/x/crypto/argon2"
)

// usernameRE is the form of a username, local or LDAP: it has none of the
// characters of an LDAP filter (DM-8).
var usernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

// CheckUsername refuses a username out of the form.
func CheckUsername(s string) error {
	if !usernameRE.MatchString(s) {
		return errors.New("a username is 1 to 63 of a-z, 0-9, '.', '_' and '-', starting with a letter or a digit")
	}
	return nil
}

// CheckPassword refuses a local user's password out of 12 to 128
// characters; there are no rules of composition.
func CheckPassword(s string) error {
	if n := utf8.RuneCountInString(s); n < 12 || n > 128 || !utf8.ValidString(s) {
		return errors.New("a password is 12 to 128 characters")
	}
	return nil
}

// Argon2id's parameters (OWASP's minimum): 19 MiB, 2 passes, 1 lane.
const (
	memoryKiB = 19 * 1024
	passes    = 2
	lanes     = 1
	saltLen   = 16
	keyLen    = 32
)

// Hash is password's Argon2id hash in the PHC string form.
func Hash(password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("passauth: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, passes, memoryKiB, lanes, keyLen)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memoryKiB, passes, lanes, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// Verify is true when hash is password's; a hash it cannot read, or with
// parameters other than Hash's, is false.
func Verify(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) ||
		parts[3] != fmt.Sprintf("m=%d,t=%d,p=%d", memoryKiB, passes, lanes) {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) != saltLen {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) != keyLen {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, passes, memoryKiB, lanes, keyLen)
	return subtle.ConstantTimeCompare(got, want) == 1
}

// dummy is a hash to verify against for an unknown user, so that it costs
// what a known one does (DM-4).
var dummy = sync.OnceValue(func() string {
	h, err := Hash("not the password of anyone")
	if err != nil {
		panic(err)
	}
	return h
})

// VerifyUnknown spends the work of a verification for a user that does not
// exist, and is false.
func VerifyUnknown(password string) bool {
	_ = Verify(dummy(), password)
	return false
}

// TokenPrefix starts an access token of a sign-in by password.
const TokenPrefix = "vehol_"

const tokenBytes = 32

// NewToken is a new access token and the SHA-256 of its secret, which is
// all the database keeps.
func NewToken() (token string, sum []byte, err error) {
	secret := make([]byte, tokenBytes)
	if _, err := rand.Read(secret); err != nil {
		return "", nil, fmt.Errorf("passauth: %w", err)
	}
	s := sha256.Sum256(secret)
	return TokenPrefix + base64.RawURLEncoding.EncodeToString(secret), s[:], nil
}

// ParseToken is the SHA-256 of a token's secret, if it has the form.
func ParseToken(token string) ([]byte, bool) {
	rest, ok := strings.CutPrefix(token, TokenPrefix)
	if !ok || len(rest) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return nil, false
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(rest)
	if err != nil || len(secret) != tokenBytes {
		return nil, false
	}
	s := sha256.Sum256(secret)
	return s[:], true
}

// Rate is a limit's refill per second and burst.
type Rate = ratelimit.Rate

// ErrLimited: too many attempts from the address.
var ErrLimited = errors.New("too many sign-in attempts from this address: wait a minute and try again")

// Gate bounds the checks of passwords: at most n at once (Argon2id's memory,
// the directory's load: DM-3), attempts per address (refused beyond), and
// failures per username (slowed beyond, never locked: DM-2).
type Gate struct {
	Address  Rate          // attempts per client address
	Username Rate          // failures per username
	Slow     time.Duration // the delay of a username over its limit
	sem      chan struct{}
	lim      ratelimit.Limiter
}

// NewGate is a gate of n checks at once, with the default limits: 10
// attempts per address then one every 12 seconds, 5 failures per username
// then one a minute before a 2-second delay.
func NewGate(n int) *Gate {
	return &Gate{
		Address:  Rate{PerSecond: 1.0 / 12, Burst: 10},
		Username: Rate{PerSecond: 1.0 / 60, Burst: 5},
		Slow:     2 * time.Second,
		sem:      make(chan struct{}, n),
	}
}

// Check runs check for username from addr within the limits, and counts a
// failure against the username.
func (g *Gate) Check(ctx context.Context, addr, username string, check func() bool) (bool, error) {
	if !g.lim.Allow("a:"+addr, g.Address) {
		return false, ErrLimited
	}
	if g.lim.Empty("u:"+username, g.Username) {
		select {
		case <-time.After(g.Slow):
		case <-ctx.Done():
			return false, ctx.Err()
		}
	}
	select {
	case g.sem <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	ok := check()
	<-g.sem
	if !ok {
		g.lim.Allow("u:"+username, g.Username)
	}
	return ok, nil
}
