package storage

import (
	"context"
	"testing"
)

func TestCacheableSecurityDashboardQuery(t *testing.T) {
	if !cacheableSecurityDashboardQuery(WAFAnalyticsQuery{Window: "24h", Interval: "1h", Limit: 50}) {
		t.Fatal("expected plain dashboard query to be cacheable")
	}

	minScore, maxScore := 5, 10
	nonCacheable := map[string]WAFAnalyticsQuery{
		"section":           {Section: "waf_core"},
		"sections":          {Sections: []string{"waf_core"}},
		"action":            {Action: "block"},
		"category":          {Category: "sqli"},
		"rule_id":           {RuleID: "r1"},
		"ip":                {IP: "1.2.3.4"},
		"path":              {Path: "/login"},
		"method":            {Method: "POST"},
		"host":              {Host: "example.com"},
		"country":           {Country: "ES"},
		"status":            {Status: "403"},
		"severity":          {Severity: "high"},
		"matched_field":     {MatchedField: "headers"},
		"user_agent":        {UserAgent: "curl"},
		"user_agent_family": {UserAgentFamily: "curl"},
		"request_id":        {RequestID: "req-1"},
		"status_class":      {StatusClass: "4xx"},
		"rule_name":         {RuleName: "SQLi"},
		"ja3":               {JA3: "abc"},
		"ja4":               {JA4: "def"},
		"asn":               {ASN: "AS123"},
		"policy":            {Policy: "default"},
		"since":             {Since: "2026-01-01T00:00:00Z"},
		"until":             {Until: "2026-01-02T00:00:00Z"},
		"cursor":            {Cursor: "123"},
		"sort":              {Sort: "asc"},
		"search":            {Search: "sqli"},
		"q":                 {Q: "sqli"},
		"min_score":         {MinScore: &minScore},
		"max_score":         {MaxScore: &maxScore},
	}
	for name, query := range nonCacheable {
		if cacheableSecurityDashboardQuery(query) {
			t.Errorf("expected %s filter to make dashboard query non-cacheable", name)
		}
	}
}

func TestSecurityDashboardCacheKeyNormalizesViewOptions(t *testing.T) {
	left := securityDashboardCacheKey(WAFAnalyticsQuery{Window: "", Interval: " 1H ", Limit: 50})
	right := securityDashboardCacheKey(WAFAnalyticsQuery{Window: "24h", Interval: "1h", Limit: 50})
	if left != right {
		t.Fatalf("cache keys differ for equivalent queries: %q != %q", left, right)
	}
	otherWindow := securityDashboardCacheKey(WAFAnalyticsQuery{Window: "7d", Interval: "1h", Limit: 50})
	if left == otherWindow {
		t.Fatal("expected different window to produce a different cache key")
	}
	otherLimit := securityDashboardCacheKey(WAFAnalyticsQuery{Window: "24h", Interval: "1h", Limit: 100})
	if left == otherLimit {
		t.Fatal("expected different limit to produce a different cache key")
	}
}

func TestCloneSecurityAnalyticsDashboardDeepCopiesMutableFields(t *testing.T) {
	source := WAFAnalyticsDashboard{
		Timeseries: []WAFTimeseriesPoint{{Timestamp: 1, Counts: map[string]int64{"block": 2}}},
		Breakdowns: map[string][]WAFBreakdownItem{
			"sections": {{Key: "waf_core"}},
		},
		Events: WAFAnalyticsEventsPage{Events: []WAFAnalyticsEvent{{
			ID:         "evt-1",
			Categories: []string{"sqli"},
			Metadata:   map[string]string{"severity": "high"},
		}}},
		AttackIntelligence: WAFAttackIntelligence{
			Categories: []WAFBreakdownItem{{Key: "sqli"}},
			Trend:      []WAFTimeseriesPoint{{Timestamp: 1, Counts: map[string]int64{"total": 2}}},
		},
		SectionAnalytics: []SecuritySectionAnalytics{{
			Section: "waf_core",
			Breakdowns: []SecurityAnalyticsBreakdown{{
				Key:   "attack_types",
				Items: []WAFBreakdownItem{{Key: "sqli"}},
			}},
			Cards: []SecurityAnalyticsCard{{Key: "attacks_blocked"}},
		}},
		Warnings: []string{"one"},
	}

	cloned := cloneSecurityAnalyticsDashboard(source)
	cloned.Timeseries[0].Counts["block"] = 99
	cloned.Breakdowns["sections"][0].Key = "changed"
	cloned.Events.Events[0].Categories[0] = "changed"
	cloned.Events.Events[0].Metadata["severity"] = "low"
	cloned.AttackIntelligence.Categories[0].Key = "changed"
	cloned.AttackIntelligence.Trend[0].Counts["total"] = 99
	cloned.SectionAnalytics[0].Breakdowns[0].Items[0].Key = "changed"
	cloned.SectionAnalytics[0].Cards[0].Value = 7
	cloned.Warnings[0] = "changed"

	if source.Timeseries[0].Counts["block"] != 2 {
		t.Fatal("clone shared timeseries counts map with source")
	}
	if source.Breakdowns["sections"][0].Key != "waf_core" {
		t.Fatal("clone shared breakdown slice with source")
	}
	if source.Events.Events[0].Categories[0] != "sqli" {
		t.Fatal("clone shared event categories slice with source")
	}
	if source.Events.Events[0].Metadata["severity"] != "high" {
		t.Fatal("clone shared event metadata map with source")
	}
	if source.AttackIntelligence.Categories[0].Key != "sqli" {
		t.Fatal("clone shared attack intelligence categories with source")
	}
	if source.AttackIntelligence.Trend[0].Counts["total"] != 2 {
		t.Fatal("clone shared attack intelligence trend counts with source")
	}
	if source.SectionAnalytics[0].Breakdowns[0].Items[0].Key != "sqli" {
		t.Fatal("clone shared section analytics items with source")
	}
	if source.SectionAnalytics[0].Cards[0].Value != 0 {
		t.Fatal("clone shared section analytics cards with source")
	}
	if source.Warnings[0] != "one" {
		t.Fatal("clone shared warnings slice with source")
	}
}

func TestSecurityDashboardCacheSkipsPartialDashboards(t *testing.T) {
	cache := &securityDashboardCache{}
	calls := 0
	load := func(context.Context, WAFAnalyticsQuery) (WAFAnalyticsDashboard, error) {
		calls++
		if calls == 1 {
			return WAFAnalyticsDashboard{Warnings: []string{"summary unavailable"}}, nil
		}
		return WAFAnalyticsDashboard{}, nil
	}
	query := WAFAnalyticsQuery{Window: "24h", Interval: "1h", Limit: 50}
	if _, err := cache.get(context.Background(), query, load); err != nil {
		t.Fatalf("first cache get error = %v", err)
	}
	if _, err := cache.get(context.Background(), query, load); err != nil {
		t.Fatalf("second cache get error = %v", err)
	}
	if calls != 2 {
		t.Fatalf("partial dashboard was cached: loader calls = %d, want 2", calls)
	}
	if _, err := cache.get(context.Background(), query, load); err != nil {
		t.Fatalf("third cache get error = %v", err)
	}
	if calls != 2 {
		t.Fatalf("complete dashboard was not cached: loader calls = %d, want 2", calls)
	}
}
