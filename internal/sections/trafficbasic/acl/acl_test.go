package acl

import (
	"fmt"
	"strings"
	"testing"
)

func newMatcher(policies ...Policy) *Matcher {
	return New(Config{Enabled: true, Policies: policies})
}

func blockPolicy(id string, block Criteria) Policy {
	return Policy{ID: id, Name: id, Enabled: true, Hosts: []string{"*"}, Block: block}
}

func TestEvaluateCriteriaAreORed(t *testing.T) {
	matcher := newMatcher(blockPolicy("policy-1", Criteria{
		Countries: []string{"ES"},
		URLs:      []string{"/admin*"},
		IPs:       []string{"203.0.113.10"},
	}))

	tests := []struct {
		name     string
		path     string
		clientIP string
		country  string
		geoKnown bool
		want     bool
		reason   string
	}{
		{name: "country", path: "/blog", clientIP: "203.0.113.20", country: "ES", geoKnown: true, want: true, reason: ReasonCountry},
		{name: "url", path: "/admin/panel", clientIP: "203.0.113.20", country: "FR", geoKnown: true, want: true, reason: ReasonURL},
		{name: "ip", path: "/blog", clientIP: "203.0.113.10", country: "FR", geoKnown: true, want: true, reason: ReasonIP},
		{name: "none", path: "/blog", clientIP: "203.0.113.20", country: "FR", geoKnown: true, want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			decision := matcher.Evaluate("example.test", test.path, test.clientIP, test.country, test.geoKnown)
			if decision.Blocked != test.want {
				t.Fatalf("Blocked = %v, want %v", decision.Blocked, test.want)
			}
			if test.want && decision.Reason != test.reason {
				t.Fatalf("Reason = %q, want %q", decision.Reason, test.reason)
			}
		})
	}
}

func TestEvaluateNormalizesPathForMatching(t *testing.T) {
	matcher := newMatcher(blockPolicy("policy-1", Criteria{URLs: []string{"/admin", "/wp-admin*"}}))
	tests := []struct {
		path string
		want bool
	}{
		{path: "/anything/../admin", want: true},
		{path: "/admin/", want: true},
		{path: "/./admin", want: true},
		{path: "/anything/../wp-admin/setup.php", want: true},
		{path: "/anything/../blog", want: false},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			decision := matcher.Evaluate("example.test", test.path, "203.0.113.10", "ES", true)
			if decision.Blocked != test.want {
				t.Fatalf("Blocked = %v, want %v for %q", decision.Blocked, test.want, test.path)
			}
		})
	}

	t.Run("exception matches cleaned path", func(t *testing.T) {
		policy := blockPolicy("policy-1", Criteria{URLs: []string{"/admin*"}})
		policy.Exceptions = Criteria{URLs: []string{"/admin/health*"}}
		withException := newMatcher(policy)
		if decision := withException.Evaluate("example.test", "/x/../admin/health", "203.0.113.10", "ES", true); decision.Blocked {
			t.Fatal("URL exception did not apply to the cleaned path")
		}
	})
}

func TestEvaluateURLMatchingIsCaseInsensitive(t *testing.T) {
	matcher := newMatcher(blockPolicy("policy-1", Criteria{URLs: []string{"/admin*"}}))
	for _, path := range []string{"/admin", "/ADMIN", "/Admin/Panel"} {
		if decision := matcher.Evaluate("example.test", path, "203.0.113.10", "ES", true); !decision.Blocked {
			t.Fatalf("expected case-insensitive block for %q", path)
		}
	}

	policy := blockPolicy("policy-1", Criteria{URLs: []string{"/admin*"}})
	policy.Exceptions = Criteria{URLs: []string{"/ADMIN/HEALTH*"}}
	withException := newMatcher(policy)
	if decision := withException.Evaluate("example.test", "/admin/health", "203.0.113.10", "ES", true); decision.Blocked {
		t.Fatal("case-insensitive URL exception did not apply")
	}
}

func TestEvaluateEmptyCriteriaDoNotBlock(t *testing.T) {
	matcher := newMatcher(blockPolicy("policy-1", Criteria{}))

	decision := matcher.Evaluate("example.test", "/admin", "203.0.113.10", "", false)
	if decision.Blocked {
		t.Fatal("policy without block criteria blocked a request")
	}
	if decision.GeoUnavailable {
		t.Fatal("policy without country criterion reported GeoUnavailable")
	}
}

func TestEvaluatePolicyWithoutCriteriaIsNoOp(t *testing.T) {
	matcher := newMatcher(Policy{ID: "policy-1", Enabled: true, Hosts: []string{"*"}})

	decision := matcher.Evaluate("example.test", "/admin", "203.0.113.10", "ES", true)
	if decision.Blocked {
		t.Fatal("no-op policy blocked a request")
	}
}

func TestEvaluateDisabledPolicyIsSkipped(t *testing.T) {
	matcher := newMatcher(
		Policy{ID: "disabled", Enabled: false, Hosts: []string{"*"}, Block: Criteria{URLs: []string{"/admin*"}}},
		Policy{ID: "enabled", Enabled: true, Hosts: []string{"*"}, Block: Criteria{URLs: []string{"/admin*"}}},
	)

	decision := matcher.Evaluate("example.test", "/admin", "203.0.113.10", "ES", true)
	if !decision.Blocked || decision.PolicyID != "enabled" {
		t.Fatalf("expected enabled policy to block, got blocked=%v policy=%q", decision.Blocked, decision.PolicyID)
	}
}

func TestEvaluateDisabledMatcherDoesNothing(t *testing.T) {
	matcher := New(Config{Enabled: false, Policies: []Policy{blockPolicy("policy-1", Criteria{URLs: []string{"/*"}})}})

	if decision := matcher.Evaluate("example.test", "/anything", "203.0.113.10", "ES", true); decision.Blocked {
		t.Fatal("disabled matcher blocked a request")
	}
}

func TestEvaluateExceptionsAreScopedToTheirCriterion(t *testing.T) {
	const clientIP = "203.0.113.10"

	tests := []struct {
		name             string
		policy           Policy
		policyExceptions Criteria
		path             string
		country          string
		geoKnown         bool
		wantReason       string
		wantBlock        bool
	}{
		{
			name:             "ip exception does not exempt url",
			policy:           blockPolicy("policy-1", Criteria{URLs: []string{"/admin*"}}),
			policyExceptions: Criteria{IPs: []string{clientIP}},
			path:             "/admin/panel",
			country:          "ES",
			geoKnown:         true,
			wantBlock:        true,
			wantReason:       ReasonURL,
		},
		{
			name:             "country exception only exempts country",
			policy:           blockPolicy("policy-1", Criteria{Countries: []string{"ES"}, URLs: []string{"/admin*"}}),
			policyExceptions: Criteria{Countries: []string{"ES"}},
			path:             "/admin/panel",
			country:          "ES",
			geoKnown:         true,
			wantBlock:        true,
			wantReason:       ReasonURL,
		},
		{
			name:             "url exception only exempts url",
			policy:           blockPolicy("policy-1", Criteria{URLs: []string{"/admin*"}, IPs: []string{clientIP}}),
			policyExceptions: Criteria{URLs: []string{"/admin*"}},
			path:             "/admin/panel",
			country:          "FR",
			geoKnown:         true,
			wantBlock:        true,
			wantReason:       ReasonIP,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			test.policy.Exceptions = test.policyExceptions
			matcher := newMatcher(test.policy)
			decision := matcher.Evaluate("example.test", test.path, clientIP, test.country, test.geoKnown)
			if decision.Blocked != test.wantBlock {
				t.Fatalf("Blocked = %v, want %v", decision.Blocked, test.wantBlock)
			}
			if test.wantBlock && decision.Reason != test.wantReason {
				t.Fatalf("Reason = %q, want %q", decision.Reason, test.wantReason)
			}
		})
	}
}

func TestEvaluateCountryFailsOpenAndKeepsEvaluating(t *testing.T) {
	matcher := newMatcher(blockPolicy("policy-1", Criteria{
		Countries: []string{"ES"},
		IPs:       []string{"203.0.113.10"},
	}))

	decision := matcher.Evaluate("example.test", "/blog", "203.0.113.10", "", false)
	if !decision.Blocked {
		t.Fatal("IP criterion did not block after country failed open")
	}
	if decision.Reason != ReasonIP {
		t.Fatalf("Reason = %q, want %q", decision.Reason, ReasonIP)
	}
	if !decision.GeoUnavailable {
		t.Fatal("expected GeoUnavailable to be reported")
	}
	if decision.PolicyID != "policy-1" {
		t.Fatalf("PolicyID = %q, want %q", decision.PolicyID, "policy-1")
	}

	open := matcher.Evaluate("example.test", "/blog", "203.0.113.20", "", false)
	if open.Blocked {
		t.Fatal("country failure must not block the request")
	}
	if !open.GeoUnavailable {
		t.Fatal("expected GeoUnavailable to be reported")
	}
}

func TestEvaluateCountryFailureContinuesWithNextPolicy(t *testing.T) {
	matcher := newMatcher(
		blockPolicy("country-only", Criteria{Countries: []string{"ES"}}),
		blockPolicy("url-only", Criteria{URLs: []string{"/admin*"}}),
	)

	decision := matcher.Evaluate("example.test", "/admin", "203.0.113.10", "", false)
	if !decision.Blocked || decision.PolicyID != "url-only" || decision.Reason != ReasonURL {
		t.Fatalf("expected url-only policy to block, got %#v", decision)
	}
	if !decision.GeoUnavailable {
		t.Fatal("expected GeoUnavailable to be reported")
	}
}

func TestEvaluateHosts(t *testing.T) {
	tests := []struct {
		name  string
		hosts []string
		host  string
		want  bool
	}{
		{name: "exact host case and port insensitive", hosts: []string{"Example.COM"}, host: "EXAMPLE.com:8443", want: true},
		{name: "exact host trailing dot", hosts: []string{"example.com."}, host: "example.com", want: true},
		{name: "exact host mismatch", hosts: []string{"example.com"}, host: "other.test", want: false},
		{name: "wildcard subdomain", hosts: []string{"*.example.com"}, host: "app.example.com:443", want: true},
		{name: "wildcard does not match apex", hosts: []string{"*.example.com"}, host: "example.com", want: false},
		{name: "wildcard does not match other domain", hosts: []string{"*.example.com"}, host: "example.org", want: false},
		{name: "wildcard star matches all", hosts: []string{"*"}, host: "anything.test", want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matcher := newMatcher(Policy{ID: "policy-1", Enabled: true, Hosts: test.hosts, Block: Criteria{URLs: []string{"/page"}}})
			decision := matcher.Evaluate(test.host, "/page", "203.0.113.10", "ES", true)
			if decision.Blocked != test.want {
				t.Fatalf("Blocked = %v, want %v", decision.Blocked, test.want)
			}
		})
	}
}

func TestEvaluateFirstBlockingPolicyWins(t *testing.T) {
	matcher := newMatcher(
		blockPolicy("first", Criteria{URLs: []string{"/admin*"}}),
		blockPolicy("second", Criteria{URLs: []string{"/admin*"}}),
	)

	decision := matcher.Evaluate("example.test", "/admin/panel", "203.0.113.10", "ES", true)
	if !decision.Blocked || decision.PolicyID != "first" {
		t.Fatalf("expected first policy to block, got blocked=%v policy=%q", decision.Blocked, decision.PolicyID)
	}
}

func TestEvaluateExemptedFirstPolicyDoesNotProtectFromSecond(t *testing.T) {
	first := blockPolicy("first", Criteria{URLs: []string{"/admin*"}})
	first.Exceptions = Criteria{URLs: []string{"/admin*"}}
	matcher := newMatcher(first, blockPolicy("second", Criteria{URLs: []string{"/admin*"}}))

	decision := matcher.Evaluate("example.test", "/admin/panel", "203.0.113.10", "ES", true)
	if !decision.Blocked || decision.PolicyID != "second" {
		t.Fatalf("expected second policy to block, got blocked=%v policy=%q", decision.Blocked, decision.PolicyID)
	}
}

func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{input: "  Example.COM:8443 ", want: "example.com"},
		{input: "example.com.", want: "example.com"},
		{input: "example.com.:443", want: "example.com"},
		{input: "*.Example.COM", want: "*.example.com"},
		{input: "*", want: "*"},
		{input: "[::1]:443", want: "::1"},
		{input: "[::1]", want: "::1"},
		{input: "   ", want: ""},
	}
	for _, test := range tests {
		t.Run(test.input, func(t *testing.T) {
			if got := NormalizeHost(test.input); got != test.want {
				t.Fatalf("NormalizeHost(%q) = %q, want %q", test.input, got, test.want)
			}
		})
	}
}

func TestCompileIgnoresBareDottedWildcard(t *testing.T) {
	matcher := newMatcher(Policy{
		ID:      "policy-1",
		Enabled: true,
		Hosts:   []string{"*."},
		Block:   Criteria{URLs: []string{"/admin*"}},
	})

	if decision := matcher.Evaluate("example.test", "/admin", "203.0.113.10", "ES", true); decision.Blocked {
		t.Fatal("malformed '*.' host compiled as a match-all host")
	}
}

func TestValidate(t *testing.T) {
	valid := Policy{
		ID:      "policy-1",
		Name:    "Example",
		Enabled: true,
		Hosts:   []string{"*"},
		Block: Criteria{
			Countries: []string{"ES"},
			URLs:      []string{"/admin*"},
			IPs:       []string{"1.2.3.4", "10.0.0.0/8"},
		},
	}
	if err := Validate(Config{Enabled: true, Policies: []Policy{valid}}); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}

	tests := []struct {
		name   string
		policy Policy
	}{
		{name: "hosts empty", policy: Policy{Enabled: true, Block: Criteria{URLs: []string{"/admin*"}}}},
		{name: "empty host entry", policy: Policy{ID: "policy-1", Enabled: true, Hosts: []string{"  "}}},
		{name: "url without leading slash", policy: Policy{ID: "policy-1", Enabled: true, Hosts: []string{"*"}, Block: Criteria{URLs: []string{"admin*"}}}},
		{name: "malformed URL glob", policy: Policy{ID: "policy-1", Enabled: true, Hosts: []string{"*"}, Block: Criteria{URLs: []string{"/admin["}}}},
		{name: "invalid CIDR", policy: Policy{ID: "policy-1", Enabled: true, Hosts: []string{"*"}, Block: Criteria{IPs: []string{"10.0.0.0/99"}}}},
		{name: "invalid IP", policy: Policy{ID: "policy-1", Enabled: true, Hosts: []string{"*"}, Block: Criteria{IPs: []string{"not-an-ip"}}}},
		{name: "country of three letters", policy: Policy{ID: "policy-1", Enabled: true, Hosts: []string{"*"}, Block: Criteria{Countries: []string{"ESP"}}}},
		{name: "mid-label wildcard host", policy: Policy{ID: "policy-1", Enabled: true, Hosts: []string{"foo.*"}}},
		{name: "bare dotted wildcard host", policy: Policy{ID: "policy-1", Enabled: true, Hosts: []string{"*."}}},
		{name: "host with interior space", policy: Policy{ID: "policy-1", Enabled: true, Hosts: []string{"foo bar.com"}}},
		{name: "empty id", policy: Policy{Enabled: true, Hosts: []string{"*"}}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := Validate(Config{Enabled: true, Policies: []Policy{test.policy}}); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}

	t.Run("too many hosts", func(t *testing.T) {
		hosts := make([]string, maxHostsPerPolicy+1)
		for index := range hosts {
			hosts[index] = fmt.Sprintf("host-%d.example.com", index)
		}
		policy := Policy{ID: "policy-1", Enabled: true, Hosts: hosts}
		if err := Validate(Config{Enabled: true, Policies: []Policy{policy}}); err == nil {
			t.Fatal("expected validation error for too many hosts")
		}
	})

	t.Run("too many policies", func(t *testing.T) {
		policies := make([]Policy, maxPolicies+1)
		for index := range policies {
			policies[index] = Policy{ID: fmt.Sprintf("policy-%d", index), Enabled: true, Hosts: []string{"*"}}
		}
		if err := Validate(Config{Enabled: true, Policies: policies}); err == nil {
			t.Fatal("expected validation error for too many policies")
		}
	})

	t.Run("duplicate ids", func(t *testing.T) {
		policies := []Policy{
			{ID: "policy-1", Enabled: true, Hosts: []string{"*"}},
			{ID: "policy-1", Enabled: true, Hosts: []string{"*"}},
		}
		if err := Validate(Config{Enabled: true, Policies: policies}); err == nil {
			t.Fatal("expected validation error for duplicate ids")
		}
	})

	t.Run("valid host forms", func(t *testing.T) {
		policy := Policy{
			ID:      "policy-1",
			Enabled: true,
			Hosts:   []string{"*", "*.example.com", "example.com", "1.2.3.4", "::1", "[::2]"},
		}
		if err := Validate(Config{Enabled: true, Policies: []Policy{policy}}); err != nil {
			t.Fatalf("valid host forms rejected: %v", err)
		}
	})

	t.Run("url too long", func(t *testing.T) {
		url := "/" + strings.Repeat("a", maxURLLength)
		if err := Validate(Config{Enabled: true, Policies: []Policy{{ID: "policy-1", Enabled: true, Hosts: []string{"*"}, Block: Criteria{URLs: []string{url}}}}}); err == nil {
			t.Fatal("expected validation error for oversized URL")
		}
	})

	t.Run("id too long", func(t *testing.T) {
		policy := Policy{ID: strings.Repeat("a", maxIDLength+1), Enabled: true, Hosts: []string{"*"}}
		if err := Validate(Config{Enabled: true, Policies: []Policy{policy}}); err == nil {
			t.Fatal("expected validation error for oversized id")
		}
	})

	t.Run("name too long", func(t *testing.T) {
		policy := Policy{ID: "policy-1", Name: strings.Repeat("a", maxNameLength+1), Enabled: true, Hosts: []string{"*"}}
		if err := Validate(Config{Enabled: true, Policies: []Policy{policy}}); err == nil {
			t.Fatal("expected validation error for oversized name")
		}
	})

	t.Run("description too long", func(t *testing.T) {
		policy := Policy{ID: "policy-1", Description: strings.Repeat("a", maxDescriptionLength+1), Enabled: true, Hosts: []string{"*"}}
		if err := Validate(Config{Enabled: true, Policies: []Policy{policy}}); err == nil {
			t.Fatal("expected validation error for oversized description")
		}
	})

	t.Run("too many entries in a list", func(t *testing.T) {
		countries := make([]string, maxEntriesPerList+1)
		for index := range countries {
			countries[index] = "ES"
		}
		policy := Policy{ID: "policy-1", Enabled: true, Hosts: []string{"*"}, Block: Criteria{Countries: countries}}
		if err := Validate(Config{Enabled: true, Policies: []Policy{policy}}); err == nil {
			t.Fatal("expected validation error for too many countries")
		}
	})

	t.Run("many policies within limit", func(t *testing.T) {
		policies := make([]Policy, maxPolicies)
		for index := range policies {
			policies[index] = Policy{ID: fmt.Sprintf("policy-%d", index), Enabled: true, Hosts: []string{"*"}}
		}
		if err := Validate(Config{Enabled: true, Policies: policies}); err != nil {
			t.Fatalf("valid config rejected: %v", err)
		}
	})
}

func TestValidateErrorMessageIncludesPolicyIndex(t *testing.T) {
	err := Validate(Config{Enabled: true, Policies: []Policy{
		{ID: "policy-1", Enabled: true, Hosts: []string{"*"}},
		{ID: "policy-2", Enabled: true, Hosts: nil},
	}})
	if err == nil {
		t.Fatal("expected validation error")
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("policy %d", 1)) {
		t.Fatalf("error = %q, want policy index", err.Error())
	}
}
