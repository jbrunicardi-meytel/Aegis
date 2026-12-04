// Package pathmatch provides the glob matching semantics shared by Traffic
// Control path rules.
package pathmatch

import (
	"path"
)

// MatchGlob reports whether requestPath matches pattern.
//
// The semantics replicate the existing Traffic Control rate-limit and WAF
// exclusion behaviour: a standard path.Match is attempted first, then, when the
// pattern ends in "*", a literal prefix comparison is used so that a trailing
// wildcard also matches across "/" separators.
func MatchGlob(pattern, requestPath string) bool {
	if matched, _ := path.Match(pattern, requestPath); matched {
		return true
	}
	if len(pattern) > 0 && pattern[len(pattern)-1] == '*' {
		prefix := pattern[:len(pattern)-1]
		if len(requestPath) >= len(prefix) && requestPath[:len(prefix)] == prefix {
			return true
		}
	}
	return false
}

// ValidGlob reports whether pattern is a syntactically valid path.Match glob.
// MatchGlob treats malformed patterns as non-matching, so callers validating
// user-provided block rules should reject them instead of silently ignoring them.
func ValidGlob(pattern string) bool {
	_, err := path.Match(pattern, "/")
	return err == nil
}
