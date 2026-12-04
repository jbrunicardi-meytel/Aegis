package trafficbasic

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	infraConfig "github.com/divinelabio/aegis/internal/infra/config"
	"github.com/divinelabio/aegis/internal/infra/storage"
	"github.com/divinelabio/aegis/internal/infra/transport"
	"github.com/divinelabio/aegis/internal/sections"
)

func newACLSection(t *testing.T, settings map[string]interface{}) *Section {
	t.Helper()
	section := New(nil, nil)
	if err := section.Init(sections.SectionConfig{Enabled: true, ProtectionLevel: 3, Settings: settings}); err != nil {
		t.Fatalf("Init() error = %v", err)
	}
	return section
}

func aclSettings(policies ...map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"acl_policies": map[string]interface{}{
			"enabled":  true,
			"policies": policies,
		},
	}
}

func aclURLPolicy(id string, urls ...string) map[string]interface{} {
	return map[string]interface{}{
		"id":      id,
		"enabled": true,
		"hosts":   []string{"*"},
		"block": map[string]interface{}{
			"urls": urls,
		},
	}
}

func TestACLAllowsWhitelistedClient(t *testing.T) {
	client := "203.0.113.10"
	settings := aclSettings(aclURLPolicy("policy-1", "/admin*"))
	settings["whitelist"] = map[string]interface{}{
		"enabled": true,
		"entries": []map[string]interface{}{{"target": client}},
	}
	section := newACLSection(t, settings)

	nextCalled := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalled = true })
	request := httptest.NewRequest(http.MethodGet, "http://example.test/admin", nil)
	request.RemoteAddr = client + ":12345"
	recorder := httptest.NewRecorder()
	section.Middleware(next).ServeHTTP(recorder, request)

	if !nextCalled {
		t.Fatal("whitelisted request did not reach the next handler")
	}
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}
	if got := recorder.Header().Get("X-Aegis-Traffic"); got != "" {
		t.Fatalf("X-Aegis-Traffic = %q, want empty", got)
	}
}

func TestACLDoesNotOverrideBlacklist(t *testing.T) {
	client := "203.0.113.10"
	settings := aclSettings(aclURLPolicy("policy-1", "/admin*"))
	settings["blacklist"] = map[string]interface{}{
		"enabled": true,
		"ips":     []string{client},
	}
	section := newACLSection(t, settings)

	nextCalled := false
	request := httptest.NewRequest(http.MethodGet, "http://example.test/admin", nil)
	request.RemoteAddr = client + ":12345"
	recorder := httptest.NewRecorder()
	section.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalled = true })).ServeHTTP(recorder, request)

	if nextCalled {
		t.Fatal("blacklisted request reached the next handler")
	}
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusForbidden)
	}
	if got := recorder.Header().Get("X-Aegis-Traffic"); got != "blacklisted" {
		t.Fatalf("X-Aegis-Traffic = %q, want %q", got, "blacklisted")
	}
}

func TestACLReturnsForbidden(t *testing.T) {
	policy := aclURLPolicy("policy-1", "/wp-admin*", "/xmlrpc.php*")
	policy["name"] = "Block wp-admin"
	section := newACLSection(t, aclSettings(policy))

	nextCalled := false
	request := httptest.NewRequest(http.MethodGet, "http://example.test/wp-admin/setup.php", nil)
	request.RemoteAddr = "203.0.113.10:12345"
	recorder := httptest.NewRecorder()
	section.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalled = true })).ServeHTTP(recorder, request)

	if nextCalled {
		t.Fatal("blocked request reached the next handler")
	}
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusForbidden)
	}
	if got := recorder.Header().Get("X-Aegis-Traffic"); got != "acl-blocked" {
		t.Fatalf("X-Aegis-Traffic = %q, want %q", got, "acl-blocked")
	}
	if got := section.Stats().Custom["acl_blocked"]; got != int64(1) {
		t.Fatalf("acl_blocked = %v, want 1", got)
	}
}

func TestACLHostScoping(t *testing.T) {
	policy := aclURLPolicy("policy-1", "/admin*")
	policy["hosts"] = []string{"admin.example.com"}
	section := newACLSection(t, aclSettings(policy))

	tests := []struct {
		name   string
		target string
		want   int
	}{
		{name: "different host is allowed", target: "http://other.example.com/admin", want: http.StatusOK},
		{name: "matching host is blocked", target: "http://admin.example.com/admin", want: http.StatusForbidden},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.target, nil)
			request.RemoteAddr = "203.0.113.10:12345"
			recorder := httptest.NewRecorder()
			section.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(recorder, request)
			if recorder.Code != test.want {
				t.Fatalf("status = %d, want %d", recorder.Code, test.want)
			}
		})
	}
}

func TestACLSkipsWhenRouteDisallowsTrafficControl(t *testing.T) {
	section := newACLSection(t, aclSettings(aclURLPolicy("policy-1", "/admin*")))

	disabled := false
	router := transport.NewRouter([]infraConfig.RouteConfig{{
		ID:      "route-1",
		Enabled: true,
		Hosts:   []string{"*"},
		Security: infraConfig.RouteSecurityConfig{
			TrafficControl: &disabled,
		},
	}})
	routeMiddleware, err := transport.NewRouteContextMiddleware(router, infraConfig.InfrastructureConfig{})
	if err != nil {
		t.Fatalf("NewRouteContextMiddleware() error = %v", err)
	}

	nextCalled := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalled = true })
	request := httptest.NewRequest(http.MethodGet, "http://example.test/admin", nil)
	request.RemoteAddr = "203.0.113.10:12345"
	recorder := httptest.NewRecorder()
	routeMiddleware(section.Middleware(next)).ServeHTTP(recorder, request)

	if !nextCalled {
		t.Fatal("request on a route without Traffic Control did not reach the next handler")
	}
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
	}
}

func TestACLRejectsInvalidConfig(t *testing.T) {
	section := New(nil, nil)
	settings := aclSettings(map[string]interface{}{
		"id":      "policy-1",
		"enabled": true,
		"hosts":   []string{"*"},
		"block": map[string]interface{}{
			"urls": []string{"admin*"},
		},
	})
	err := section.Init(sections.SectionConfig{Enabled: true, ProtectionLevel: 3, Settings: settings})
	if err == nil {
		t.Fatal("Init() accepted a URL pattern without a leading slash")
	}

	settings = aclSettings(map[string]interface{}{
		"id":      "policy-1",
		"enabled": true,
		"hosts":   []string{},
	})
	if err := section.Init(sections.SectionConfig{Enabled: true, ProtectionLevel: 3, Settings: settings}); err == nil {
		t.Fatal("Init() accepted a policy without hosts")
	}
}

func TestACLConfigValidationRunsBeforePersist(t *testing.T) {
	persistCalls := 0
	section := New(nil, nil, func(string, sections.SectionConfig) error {
		persistCalls++
		return nil
	})

	invalidBody := `{"acl_policies":{"enabled":true,"policies":[{"id":"policy-1","enabled":true,"hosts":[],"block":{"urls":["/admin*"]}}]}}`
	recorder := httptest.NewRecorder()
	section.handleConfig(recorder, httptest.NewRequest(http.MethodPut, "/config", strings.NewReader(invalidBody)))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("invalid config status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}
	if persistCalls != 0 {
		t.Fatalf("invalid ACL configuration was persisted %d time(s)", persistCalls)
	}

	validBody := `{"acl_policies":{"enabled":true,"policies":[{"id":"policy-1","enabled":true,"hosts":["*"],"block":{"urls":["/admin*"]}}]}}`
	recorder = httptest.NewRecorder()
	section.handleConfig(recorder, httptest.NewRequest(http.MethodPut, "/config", strings.NewReader(validBody)))
	if recorder.Code != http.StatusOK {
		t.Fatalf("valid config status = %d, want %d: %s", recorder.Code, http.StatusOK, recorder.Body.String())
	}
	if persistCalls != 1 {
		t.Fatalf("valid ACL configuration persist calls = %d, want 1", persistCalls)
	}
}

func TestACLConfigEndpointAcceptsACLPolicies(t *testing.T) {
	section := New(nil, nil)
	body := `{"acl_policies":{"enabled":true,"policies":[{"id":"policy-1","enabled":true,"hosts":["*"],"block":{"urls":["/admin*","/wp-admin*"]}}]}}`
	recorder := httptest.NewRecorder()
	section.handleConfig(recorder, httptest.NewRequest(http.MethodPut, "/config", strings.NewReader(body)))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d: %s", recorder.Code, http.StatusOK, recorder.Body.String())
	}
	stored, ok := section.GetConfig().Settings["acl_policies"].(map[string]interface{})
	if !ok {
		t.Fatalf("acl_policies was not stored: %#v", section.GetConfig().Settings["acl_policies"])
	}
	if enabled, _ := stored["enabled"].(bool); !enabled {
		t.Fatalf("stored acl_policies.enabled = %v, want true", stored["enabled"])
	}

	getRecorder := httptest.NewRecorder()
	section.handleConfig(getRecorder, httptest.NewRequest(http.MethodGet, "/config", nil))
	if getRecorder.Code != http.StatusOK {
		t.Fatalf("GET status = %d, want %d", getRecorder.Code, http.StatusOK)
	}
	var response map[string]interface{}
	if err := json.Unmarshal(getRecorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("GET response is not valid JSON: %v", err)
	}
	if _, ok := response["acl_policies"]; !ok {
		t.Fatalf("GET response dropped acl_policies: %#v", response)
	}
}

func TestACLInitAcceptsLegacyStringExceptions(t *testing.T) {
	settings := aclSettings(map[string]interface{}{
		"id":      "policy-1",
		"enabled": true,
		"hosts":   []string{"*"},
		"block": map[string]interface{}{
			"urls": []string{"/admin*"},
		},
		"exceptions": map[string]interface{}{
			"urls": []string{"/admin/health*"},
		},
	})
	section := newACLSection(t, settings)

	tests := []struct {
		name   string
		target string
		want   int
	}{
		{name: "legacy exception applies", target: "http://example.test/admin/health", want: http.StatusOK},
		{name: "blocked path still blocked", target: "http://example.test/admin/users", want: http.StatusForbidden},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.target, nil)
			request.RemoteAddr = "203.0.113.10:12345"
			recorder := httptest.NewRecorder()
			section.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(recorder, request)
			if recorder.Code != test.want {
				t.Fatalf("status = %d, want %d", recorder.Code, test.want)
			}
		})
	}
}

func TestACLInitAcceptsMixedLegacyExceptionEntries(t *testing.T) {
	policy := aclURLPolicy("policy-1", "/admin*")
	policy["exceptions"] = map[string]interface{}{
		"urls": []interface{}{
			"/admin/health*",
			map[string]interface{}{"ips": []string{"203.0.113.10"}},
		},
	}
	section := newACLSection(t, aclSettings(policy))

	tests := []struct {
		name   string
		target string
		remote string
		want   int
	}{
		{name: "legacy string entry", target: "http://example.test/admin/health", remote: "203.0.113.20:12345", want: http.StatusOK},
		{name: "new map entry", target: "http://example.test/admin/users", remote: "203.0.113.10:12345", want: http.StatusOK},
		{name: "no exception", target: "http://example.test/admin/users", remote: "203.0.113.20:12345", want: http.StatusForbidden},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, test.target, nil)
			request.RemoteAddr = test.remote
			recorder := httptest.NewRecorder()
			section.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(recorder, request)
			if recorder.Code != test.want {
				t.Fatalf("status = %d, want %d", recorder.Code, test.want)
			}
		})
	}
}

func TestACLComposedExceptionThroughInit(t *testing.T) {
	settings := aclSettings(map[string]interface{}{
		"id":      "policy-1",
		"enabled": true,
		"hosts":   []string{"*"},
		"block": map[string]interface{}{
			"urls": []string{"/admin*"},
		},
		"exceptions": map[string]interface{}{
			"urls": []map[string]interface{}{
				{"urls": []string{"/admin/health*"}},
				{"ips": []string{"203.0.113.10"}},
			},
		},
	})
	section := newACLSection(t, settings)

	exempt := httptest.NewRequest(http.MethodGet, "http://example.test/admin/health", nil)
	exempt.RemoteAddr = "203.0.113.20:12345"
	exemptRecorder := httptest.NewRecorder()
	section.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(exemptRecorder, exempt)
	if exemptRecorder.Code != http.StatusOK {
		t.Fatalf("exempted status = %d, want %d", exemptRecorder.Code, http.StatusOK)
	}

	exemptByIP := httptest.NewRequest(http.MethodGet, "http://example.test/admin/users", nil)
	exemptByIP.RemoteAddr = "203.0.113.10:12345"
	ipRecorder := httptest.NewRecorder()
	section.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(ipRecorder, exemptByIP)
	if ipRecorder.Code != http.StatusOK {
		t.Fatalf("exempted-by-IP status = %d, want %d", ipRecorder.Code, http.StatusOK)
	}

	blocked := httptest.NewRequest(http.MethodGet, "http://example.test/admin/users", nil)
	blocked.RemoteAddr = "203.0.113.20:12345"
	blockedRecorder := httptest.NewRecorder()
	section.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(blockedRecorder, blocked)
	if blockedRecorder.Code != http.StatusForbidden {
		t.Fatalf("blocked status = %d, want %d", blockedRecorder.Code, http.StatusForbidden)
	}
}

func TestACLConfigEndpointRejectsLegacyKey(t *testing.T) {
	section := New(nil, nil)
	recorder := httptest.NewRecorder()
	section.handleConfig(recorder, httptest.NewRequest(http.MethodPut, "/config", strings.NewReader(`{"url_block":{"enabled":true}}`)))

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}
}

func TestACLBlockLogsSectionEvent(t *testing.T) {
	cases := []struct {
		name     string
		named    bool
		wantRule string
	}{
		{name: "named policy", named: true, wantRule: "Block admin"},
		{name: "unnamed policy", named: false, wantRule: "ACL Policy"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var events []storage.SectionEventLog
			restore := storage.SetSectionEventHookForTest(func(event storage.SectionEventLog) {
				events = append(events, event)
			})
			defer restore()

			policy := aclURLPolicy("policy-1", "/admin*")
			if tc.named {
				policy["name"] = "Block admin"
			}
			section := newACLSection(t, aclSettings(policy))

			request := httptest.NewRequest(http.MethodGet, "http://example.test/admin/panel", nil)
			request.RemoteAddr = "203.0.113.10:12345"
			recorder := httptest.NewRecorder()
			section.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(recorder, request)

			if recorder.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d", recorder.Code, http.StatusForbidden)
			}
			if len(events) != 1 {
				t.Fatalf("section events = %d, want 1", len(events))
			}
			event := events[0]
			if event.Section != "traffic_control" {
				t.Fatalf("section = %q, want traffic_control", event.Section)
			}
			if event.EventType != "acl_policies" {
				t.Fatalf("event_type = %q, want acl_policies", event.EventType)
			}
			if event.Action != "block" {
				t.Fatalf("action = %q, want block", event.Action)
			}
			if event.RuleID != "traffic-acl:policy-1" {
				t.Fatalf("rule_id = %q, want traffic-acl:policy-1", event.RuleID)
			}
			if event.RuleName != tc.wantRule {
				t.Fatalf("rule_name = %q, want %q", event.RuleName, tc.wantRule)
			}
			if event.Score != 12 {
				t.Fatalf("score = %d, want 12", event.Score)
			}
			if event.StatusCode != http.StatusForbidden {
				t.Fatalf("status_code = %d, want %d", event.StatusCode, http.StatusForbidden)
			}

			var metadata map[string]string
			if err := json.Unmarshal([]byte(event.Metadata), &metadata); err != nil {
				t.Fatalf("metadata is not valid JSON: %v", err)
			}
			if metadata["reason"] != "acl_url_blocked" {
				t.Fatalf("reason = %q, want acl_url_blocked", metadata["reason"])
			}
			if metadata["category"] != "acl_policies" {
				t.Fatalf("category = %q, want acl_policies", metadata["category"])
			}
			if metadata["severity"] != "high" {
				t.Fatalf("severity = %q, want high", metadata["severity"])
			}
		})
	}
}

func TestACLConfigEndpointRejectsUnknownKey(t *testing.T) {
	section := New(nil, nil)
	recorder := httptest.NewRecorder()
	section.handleConfig(recorder, httptest.NewRequest(http.MethodPut, "/config", strings.NewReader(`{"unknown_key":true}`)))

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}
}
