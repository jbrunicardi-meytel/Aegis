package wafbasic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/divinelabio/aegis/internal/infra/requestctx"
	"github.com/divinelabio/aegis/internal/sections"
)

func TestMiddlewareSkipsWAFForWhitelistedRequest(t *testing.T) {
	section := New(nil)
	if err := section.Init(sections.SectionConfig{
		Enabled:         true,
		ProtectionLevel: 3,
		Settings:        map[string]interface{}{"engine": map[string]interface{}{"enable_crs": false}},
	}); err != nil {
		t.Fatalf("Init() error = %v", err)
	}

	nextCalled := false
	request := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	request = request.WithContext(requestctx.WithWhitelistBypass(context.Background()))
	section.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { nextCalled = true })).ServeHTTP(httptest.NewRecorder(), request)

	if !nextCalled {
		t.Fatal("whitelisted request did not reach the next handler")
	}
	if got := section.total.Load(); got != 0 {
		t.Fatalf("WAF transaction count = %d, want 0 for bypassed request", got)
	}
}

func TestInitPreservesRuleIDsInExclusionsData(t *testing.T) {
	var settings map[string]interface{}
	err := json.Unmarshal([]byte(`{"engine":{"enable_crs":false},"exclusions_data":[{"id":"first","rule_id":"932235","paths":["/first"],"enabled":true,"created_at":"2026-11-16T15:36:00.697224788Z"},{"id":"second","rule_id":"941100","paths":["/second"],"enabled":true,"created_at":"2026-11-16T15:37:00Z"}]}`), &settings)
	if err != nil {
		t.Fatal(err)
	}

	section := New(nil)
	if err := section.Init(sections.SectionConfig{Enabled: true, Settings: settings}); err != nil {
		t.Fatalf("Init() error = %v", err)
	}
	if len(section.exclusions) != 2 {
		t.Fatalf("got %d exclusions, want 2", len(section.exclusions))
	}
	for index, want := range []string{"932235", "941100"} {
		if got := section.exclusions[index].RuleID; got != want {
			t.Errorf("exclusions[%d].RuleID = %q, want %q", index, got, want)
		}
	}
}

func newWAFTestSection(t *testing.T, settings map[string]interface{}) *Section {
	t.Helper()
	section := New(nil)
	if err := section.Init(sections.SectionConfig{Enabled: true, ProtectionLevel: 3, Settings: settings}); err != nil {
		t.Fatalf("Init() error = %v", err)
	}
	return section
}

func runWAFRequest(t *testing.T, section *Section, request *http.Request) int {
	t.Helper()
	nextCalled := false
	handler := section.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if nextCalled {
		return http.StatusOK
	}
	return recorder.Code
}

func TestCorazaTransactionSupportsRuleRemoval(t *testing.T) {
	section := newWAFTestSection(t, map[string]interface{}{
		"engine": map[string]interface{}{"enable_crs": false},
	})
	tx := section.waf.NewTransaction()
	defer tx.Close()
	if _, ok := tx.(transactionRuleRemover); !ok {
		t.Fatal("coraza transaction no longer implements RemoveRuleByID/RemoveRuleTargetByID; rule-scoped exclusions would silently stop working")
	}
}

func TestMiddlewareAppliesRuleScopedPathExclusion(t *testing.T) {
	section := newWAFTestSection(t, map[string]interface{}{
		"engine": map[string]interface{}{"enable_crs": false},
		"custom_rules": []string{
			`SecRule REQUEST_FILENAME "@endsWith .dll" "id:920440,phase:1,deny,status:403,msg:'dll blocked'"`,
		},
		"exclusions_data": []map[string]interface{}{
			{
				"id":      "excl-cookieauth",
				"rule_id": "920440",
				"paths":   []string{"/CookieAuth.dll"},
				"enabled": true,
			},
		},
	})

	allowed := httptest.NewRequest(http.MethodGet, "http://nexus.grupocortefiel.com/CookieAuth.dll?GetLogon&reason=0", nil)
	if got := runWAFRequest(t, section, allowed); got != http.StatusOK {
		t.Fatalf("excluded path status = %d, want %d", got, http.StatusOK)
	}

	blocked := httptest.NewRequest(http.MethodGet, "http://nexus.grupocortefiel.com/other.dll", nil)
	if got := runWAFRequest(t, section, blocked); got != http.StatusForbidden {
		t.Fatalf("non-excluded path status = %d, want %d", got, http.StatusForbidden)
	}
}

func TestMiddlewareIgnoresInactiveRuleScopedExclusion(t *testing.T) {
	cases := []struct {
		name      string
		exclusion map[string]interface{}
	}{
		{
			name: "disabled",
			exclusion: map[string]interface{}{
				"id": "excl-disabled", "rule_id": "920440", "paths": []string{"/test.dll"}, "enabled": false,
			},
		},
		{
			name: "expired",
			exclusion: map[string]interface{}{
				"id": "excl-expired", "rule_id": "920440", "paths": []string{"/test.dll"}, "enabled": true,
				"expires_at": "2020-01-01T00:00:00Z",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			section := newWAFTestSection(t, map[string]interface{}{
				"engine": map[string]interface{}{"enable_crs": false},
				"custom_rules": []string{
					`SecRule REQUEST_FILENAME "@endsWith .dll" "id:920440,phase:1,deny,status:403,msg:'dll blocked'"`,
				},
				"exclusions_data": []map[string]interface{}{tc.exclusion},
			})
			request := httptest.NewRequest(http.MethodGet, "http://example.test/test.dll", nil)
			if got := runWAFRequest(t, section, request); got != http.StatusForbidden {
				t.Fatalf("inactive exclusion status = %d, want %d", got, http.StatusForbidden)
			}
		})
	}
}

func TestMiddlewareAppliesRuleScopedParameterExclusion(t *testing.T) {
	section := newWAFTestSection(t, map[string]interface{}{
		"engine": map[string]interface{}{"enable_crs": false},
		"custom_rules": []string{
			`SecRule ARGS "@contains attack" "id:920500,phase:2,deny,status:403,msg:'argument blocked'"`,
		},
		"exclusions_data": []map[string]interface{}{
			{
				"id":      "excl-param",
				"rule_id": "920500",
				"params":  []string{"ARGS:safe"},
				"enabled": true,
			},
		},
	})

	excluded := httptest.NewRequest(http.MethodPost, "http://example.test/form", strings.NewReader("safe=attack"))
	excluded.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if got := runWAFRequest(t, section, excluded); got != http.StatusOK {
		t.Fatalf("excluded parameter status = %d, want %d", got, http.StatusOK)
	}

	blocked := httptest.NewRequest(http.MethodPost, "http://example.test/form", strings.NewReader("danger=attack"))
	blocked.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if got := runWAFRequest(t, section, blocked); got != http.StatusForbidden {
		t.Fatalf("non-excluded parameter status = %d, want %d", got, http.StatusForbidden)
	}
}

func TestMiddlewareAppliesRuleScopedIPExclusion(t *testing.T) {
	section := newWAFTestSection(t, map[string]interface{}{
		"engine": map[string]interface{}{"enable_crs": false},
		"custom_rules": []string{
			`SecRule REQUEST_FILENAME "@endsWith .dll" "id:920440,phase:1,deny,status:403,msg:'dll blocked'"`,
		},
		"exclusions_data": []map[string]interface{}{
			{
				"id":      "excl-ip",
				"rule_id": "920440",
				"ips":     []string{"148.3.205.57"},
				"enabled": true,
			},
		},
	})

	allowed := httptest.NewRequest(http.MethodGet, "http://example.test/test.dll", nil)
	allowed.RemoteAddr = "148.3.205.57:443"
	if got := runWAFRequest(t, section, allowed); got != http.StatusOK {
		t.Fatalf("excluded IP status = %d, want %d", got, http.StatusOK)
	}

	blocked := httptest.NewRequest(http.MethodGet, "http://example.test/test.dll", nil)
	blocked.RemoteAddr = "198.51.100.7:443"
	if got := runWAFRequest(t, section, blocked); got != http.StatusForbidden {
		t.Fatalf("non-excluded IP status = %d, want %d", got, http.StatusForbidden)
	}
}

func TestConfigTestAppliesRuleScopedExclusion(t *testing.T) {
	section := newWAFTestSection(t, map[string]interface{}{
		"engine": map[string]interface{}{"enable_crs": false},
		"custom_rules": []string{
			`SecRule REQUEST_FILENAME "@endsWith .dll" "id:920440,phase:1,deny,status:403,msg:'dll blocked'"`,
		},
		"exclusions_data": []map[string]interface{}{
			{
				"id":      "excl-cookieauth",
				"rule_id": "920440",
				"paths":   []string{"/CookieAuth.dll"},
				"enabled": true,
			},
		},
	})

	request := httptest.NewRequest(http.MethodPost, "/api/sections/waf_core/config/test", strings.NewReader(`{"method":"GET","uri":"/CookieAuth.dll"}`))
	recorder := httptest.NewRecorder()
	section.handleConfigTest(recorder, request)

	var response struct {
		Blocked bool `json:"blocked"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode config test response: %v (body %q)", err, recorder.Body.String())
	}
	if response.Blocked {
		t.Fatalf("config test reported a block for an excluded path: %s", recorder.Body.String())
	}
}

func TestMiddlewareAppliesCRSRulePathExclusion(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	crsPath := filepath.Join(repoRoot, "data", "rules", "crs")
	setupPath := filepath.Join(repoRoot, "data", "rules", "crs-setup.conf")
	if _, err := os.Stat(crsPath); err != nil {
		t.Skipf("CRS rules not available: %v", err)
	}
	settings := func(withExclusion bool) map[string]interface{} {
		values := map[string]interface{}{
			"engine": map[string]interface{}{
				"enable_crs":     true,
				"crs_path":       crsPath,
				"crs_setup_path": setupPath,
			},
		}
		if withExclusion {
			values["exclusions_data"] = []map[string]interface{}{
				{
					"id":      "excl-cookieauth",
					"rule_id": "920440",
					"paths":   []string{"/CookieAuth.dll"},
					"enabled": true,
				},
			}
		}
		return values
	}

	blocked := httptest.NewRequest(http.MethodGet, "http://nexus.grupocortefiel.com/CookieAuth.dll?GetLogon&reason=0&formdir=5", nil)
	if got := runWAFRequest(t, newWAFTestSection(t, settings(false)), blocked); got != http.StatusForbidden {
		t.Fatalf("CRS status without exclusion = %d, want %d", got, http.StatusForbidden)
	}

	allowed := httptest.NewRequest(http.MethodGet, "http://nexus.grupocortefiel.com/CookieAuth.dll?GetLogon&reason=0&formdir=5", nil)
	if got := runWAFRequest(t, newWAFTestSection(t, settings(true)), allowed); got != http.StatusOK {
		t.Fatalf("CRS status with exclusion = %d, want %d", got, http.StatusOK)
	}
}

func TestIsInternalCRSRule(t *testing.T) {
	tests := []struct {
		name string
		id   int
		want bool
	}{
		{name: "initialization rule", id: 900000, want: true},
		{name: "anomaly evaluation rule", id: 949110, want: true},
		{name: "phase one paranoia marker", id: 913013, want: true},
		{name: "phase two paranoia marker", id: 911012, want: true},
		{name: "response paranoia marker", id: 959018, want: true},
		{name: "XSS target optimization control", id: 941010, want: true},
		{name: "inbound score aggregation", id: 949052, want: true},
		{name: "outbound score aggregation", id: 959052, want: true},
		{name: "correlation reporting", id: 980170, want: true},
		{name: "scanner detection rule", id: 913100, want: false},
		{name: "LFI detection rule", id: 930130, want: false},
		{name: "XSS detection rule", id: 941100, want: false},
		{name: "unrelated custom rule", id: 123013, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isInternalCRSRule(tt.id); got != tt.want {
				t.Errorf("isInternalCRSRule(%d) = %t, want %t", tt.id, got, tt.want)
			}
		})
	}
}
