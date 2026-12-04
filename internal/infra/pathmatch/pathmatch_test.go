package pathmatch

import "testing"

func TestValidGlob(t *testing.T) {
	tests := []struct {
		pattern string
		want    bool
	}{
		{pattern: "/admin*", want: true},
		{pattern: "/file?.txt", want: true},
		{pattern: "/v[12]", want: true},
		{pattern: "/admin[", want: false},
		{pattern: "/v[", want: false},
	}
	for _, test := range tests {
		t.Run(test.pattern, func(t *testing.T) {
			if got := ValidGlob(test.pattern); got != test.want {
				t.Fatalf("ValidGlob(%q) = %v, want %v", test.pattern, got, test.want)
			}
		})
	}
}

func TestMatchGlob(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		path    string
		want    bool
	}{
		{name: "exact match", pattern: "/health", path: "/health", want: true},
		{name: "exact mismatch", pattern: "/health", path: "/healthz", want: false},
		{name: "trailing wildcard prefix", pattern: "/wp-admin*", path: "/wp-admin", want: true},
		{name: "trailing wildcard nested path", pattern: "/wp-admin*", path: "/wp-admin/setup.php", want: true},
		{name: "trailing wildcard exclusion", pattern: "/wp-admin*", path: "/blog", want: false},
		{name: "question mark single character", pattern: "/file?.txt", path: "/file1.txt", want: true},
		{name: "question mark rejects two characters", pattern: "/file?.txt", path: "/file12.txt", want: false},
		{name: "character class", pattern: "/v[12]", path: "/v2", want: true},
		{name: "character class mismatch", pattern: "/v[12]", path: "/v3", want: false},
		{name: "case sensitive", pattern: "/Admin*", path: "/admin/panel", want: false},
		{name: "unrelated path", pattern: "/api/*", path: "/health", want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := MatchGlob(test.pattern, test.path); got != test.want {
				t.Fatalf("MatchGlob(%q, %q) = %v, want %v", test.pattern, test.path, got, test.want)
			}
		})
	}
}
