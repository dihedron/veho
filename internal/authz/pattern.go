package authz

import (
	"errors"
	"regexp"
	"sync"
)

// MaxPattern is the longest pattern of SPIFFE IDs, in bytes (ligo's limit).
const MaxPattern = 512

// ErrPattern refuses a pattern that is too long or not RE2.
var ErrPattern = errors.New("authz: a pattern is an RE2 expression of at most 512 bytes")

// CompilePattern compiles a pattern of SPIFFE IDs to match whole IDs: a
// prefix or a suffix around a matching ID does not match (§8.1).
func CompilePattern(p string) (*regexp.Regexp, error) {
	if p == "" || len(p) > MaxPattern {
		return nil, ErrPattern
	}
	// alone first: a pattern such as ")|(" would otherwise escape the
	// anchors around it; a valid one is balanced, and the group keeps it whole
	if _, err := regexp.Compile(p); err != nil {
		return nil, errors.Join(ErrPattern, err)
	}
	re, err := regexp.Compile(`\A(?:` + p + `)\z`)
	if err != nil {
		return nil, errors.Join(ErrPattern, err)
	}
	return re, nil
}

// patterns caches compiled patterns; it is emptied when it grows past
// maxCached, which bounds its memory to the patterns in use.
var patterns struct {
	sync.Mutex
	m map[string]*regexp.Regexp
}

const maxCached = 10000

// MatchPattern is true when the whole id matches the pattern p; a pattern
// that does not compile matches nothing.
func MatchPattern(p, id string) bool {
	patterns.Lock()
	re, ok := patterns.m[p]
	patterns.Unlock()
	if !ok {
		var err error
		if re, err = CompilePattern(p); err != nil {
			return false
		}
		patterns.Lock()
		if patterns.m == nil || len(patterns.m) >= maxCached {
			patterns.m = map[string]*regexp.Regexp{}
		}
		patterns.m[p] = re
		patterns.Unlock()
	}
	return re.MatchString(id)
}
