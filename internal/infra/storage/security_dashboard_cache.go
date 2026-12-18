package storage

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	securityDashboardCacheTTL        = 30 * time.Second
	securityDashboardCacheMaxEntries = 64
)

type securityDashboardCacheEntry struct {
	dashboard WAFAnalyticsDashboard
	expiresAt time.Time
}

type securityDashboardCall struct {
	done      chan struct{}
	dashboard WAFAnalyticsDashboard
	err       error
}

// securityDashboardCache makes the unfiltered Security Dashboard read-through
// and coalesces concurrent refreshes. Filtered or paginated views remain live
// so operators never receive a cached search result.
type securityDashboardCache struct {
	mu       sync.Mutex
	entries  map[string]securityDashboardCacheEntry
	inflight map[string]*securityDashboardCall
}

var defaultSecurityDashboardCache securityDashboardCache

func GetCachedSecurityAnalyticsDashboard(q WAFAnalyticsQuery) (WAFAnalyticsDashboard, error) {
	return GetCachedSecurityAnalyticsDashboardContext(context.Background(), q)
}

func GetCachedSecurityAnalyticsDashboardContext(ctx context.Context, q WAFAnalyticsQuery) (WAFAnalyticsDashboard, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	return defaultSecurityDashboardCache.get(ctx, q, GetSecurityAnalyticsDashboardContext)
}

func (c *securityDashboardCache) get(ctx context.Context, q WAFAnalyticsQuery, load func(context.Context, WAFAnalyticsQuery) (WAFAnalyticsDashboard, error)) (WAFAnalyticsDashboard, error) {
	if err := ctx.Err(); err != nil {
		return WAFAnalyticsDashboard{}, err
	}
	if !cacheableSecurityDashboardQuery(q) {
		return load(ctx, q)
	}

	key := securityDashboardCacheKey(q)
	now := time.Now()
	c.mu.Lock()
	if entry, ok := c.entries[key]; ok && now.Before(entry.expiresAt) {
		dashboard := cloneSecurityAnalyticsDashboard(entry.dashboard)
		c.mu.Unlock()
		return dashboard, nil
	}
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		select {
		case <-call.done:
			return cloneSecurityAnalyticsDashboard(call.dashboard), call.err
		case <-ctx.Done():
			return WAFAnalyticsDashboard{}, ctx.Err()
		}
	}
	if c.entries == nil {
		c.entries = make(map[string]securityDashboardCacheEntry)
	}
	if c.inflight == nil {
		c.inflight = make(map[string]*securityDashboardCall)
	}
	call := &securityDashboardCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	dashboard, err := load(ctx, q)

	c.mu.Lock()
	call.dashboard = cloneSecurityAnalyticsDashboard(dashboard)
	call.err = err
	delete(c.inflight, key)
	if err == nil && len(dashboard.Warnings) == 0 {
		c.evictOneEntryIfFull()
		c.entries[key] = securityDashboardCacheEntry{
			dashboard: cloneSecurityAnalyticsDashboard(dashboard),
			expiresAt: time.Now().Add(securityDashboardCacheTTL),
		}
	}
	close(call.done)
	c.mu.Unlock()
	return dashboard, err
}

func cacheableSecurityDashboardQuery(q WAFAnalyticsQuery) bool {
	return q.Section == "" && len(q.Sections) == 0 &&
		q.Action == "" && q.Category == "" && q.RuleID == "" && q.IP == "" &&
		q.Path == "" && q.Method == "" && q.Host == "" && q.Country == "" &&
		q.Status == "" && q.Severity == "" && q.MatchedField == "" &&
		q.UserAgent == "" && q.UserAgentFamily == "" && q.RequestID == "" &&
		q.StatusClass == "" && q.RuleName == "" && q.JA3 == "" && q.JA4 == "" &&
		q.ASN == "" && q.Policy == "" && q.Since == "" && q.Until == "" &&
		q.Cursor == "" && q.Sort == "" && q.Search == "" && q.Q == "" &&
		q.MinScore == nil && q.MaxScore == nil
}

func securityDashboardCacheKey(q WAFAnalyticsQuery) string {
	return strings.Join([]string{
		defaultWindow(q.Window),
		strings.ToLower(strings.TrimSpace(q.Interval)),
		strconv.Itoa(q.Limit),
	}, "\x00")
}

func (c *securityDashboardCache) evictOneEntryIfFull() {
	if len(c.entries) < securityDashboardCacheMaxEntries {
		return
	}
	now := time.Now()
	for key, entry := range c.entries {
		if !now.Before(entry.expiresAt) {
			delete(c.entries, key)
			return
		}
	}
	for key := range c.entries {
		delete(c.entries, key)
		return
	}
}

func cloneSecurityAnalyticsDashboard(source WAFAnalyticsDashboard) WAFAnalyticsDashboard {
	cloned := source
	cloned.Timeseries = cloneWAFTimeseriesPoints(source.Timeseries)
	if source.Breakdowns != nil {
		cloned.Breakdowns = make(map[string][]WAFBreakdownItem, len(source.Breakdowns))
		for dimension, items := range source.Breakdowns {
			cloned.Breakdowns[dimension] = cloneWAFBreakdownItems(items)
		}
	}
	if source.Events.Events != nil {
		cloned.Events.Events = make([]WAFAnalyticsEvent, len(source.Events.Events))
		for index, event := range source.Events.Events {
			cloned.Events.Events[index] = cloneWAFAnalyticsEvent(event)
		}
	}
	cloned.AttackIntelligence = WAFAttackIntelligence{
		Categories:        cloneWAFBreakdownItems(source.AttackIntelligence.Categories),
		Severities:        cloneWAFBreakdownItems(source.AttackIntelligence.Severities),
		AnomalyScoreBands: cloneWAFBreakdownItems(source.AttackIntelligence.AnomalyScoreBands),
		Trend:             cloneWAFTimeseriesPoints(source.AttackIntelligence.Trend),
	}
	cloned.RuleEffectiveness = WAFRuleEffectiveness{
		TopBlockingRules:   cloneWAFBreakdownItems(source.RuleEffectiveness.TopBlockingRules),
		TopDetectOnlyRules: cloneWAFBreakdownItems(source.RuleEffectiveness.TopDetectOnlyRules),
		NoisyRules:         cloneWAFBreakdownItems(source.RuleEffectiveness.NoisyRules),
		MatchedFields:      cloneWAFBreakdownItems(source.RuleEffectiveness.MatchedFields),
	}
	if source.SectionAnalytics != nil {
		cloned.SectionAnalytics = make([]SecuritySectionAnalytics, len(source.SectionAnalytics))
		for index, section := range source.SectionAnalytics {
			cloned.SectionAnalytics[index] = cloneSecuritySectionAnalytics(section)
		}
	}
	if source.TuningRecommendations != nil {
		cloned.TuningRecommendations = make([]WAFTuningRecommendation, len(source.TuningRecommendations))
		copy(cloned.TuningRecommendations, source.TuningRecommendations)
	}
	cloned.Warnings = cloneStrings(source.Warnings)
	return cloned
}

func cloneWAFTimeseriesPoints(source []WAFTimeseriesPoint) []WAFTimeseriesPoint {
	if source == nil {
		return nil
	}
	cloned := make([]WAFTimeseriesPoint, len(source))
	for index, point := range source {
		cloned[index] = point
		if point.Counts != nil {
			counts := make(map[string]int64, len(point.Counts))
			for key, count := range point.Counts {
				counts[key] = count
			}
			cloned[index].Counts = counts
		}
	}
	return cloned
}

func cloneWAFBreakdownItems(source []WAFBreakdownItem) []WAFBreakdownItem {
	if source == nil {
		return nil
	}
	cloned := make([]WAFBreakdownItem, len(source))
	copy(cloned, source)
	return cloned
}

func cloneSecuritySectionAnalytics(source SecuritySectionAnalytics) SecuritySectionAnalytics {
	cloned := source
	if source.Breakdowns != nil {
		cloned.Breakdowns = make([]SecurityAnalyticsBreakdown, len(source.Breakdowns))
		for index, breakdown := range source.Breakdowns {
			cloned.Breakdowns[index] = breakdown
			cloned.Breakdowns[index].Items = cloneWAFBreakdownItems(breakdown.Items)
		}
	}
	if source.Cards != nil {
		cloned.Cards = make([]SecurityAnalyticsCard, len(source.Cards))
		copy(cloned.Cards, source.Cards)
	}
	return cloned
}

func cloneWAFAnalyticsEvent(source WAFAnalyticsEvent) WAFAnalyticsEvent {
	cloned := source
	cloned.RuleIDs = cloneStrings(source.RuleIDs)
	cloned.RuleMessages = cloneStrings(source.RuleMessages)
	cloned.Categories = cloneStrings(source.Categories)
	cloned.Severities = cloneStrings(source.Severities)
	cloned.MatchedFields = cloneStrings(source.MatchedFields)
	cloned.ExclusionIDs = cloneStrings(source.ExclusionIDs)
	if source.Metadata != nil {
		metadata := make(map[string]string, len(source.Metadata))
		for key, value := range source.Metadata {
			metadata[key] = value
		}
		cloned.Metadata = metadata
	}
	return cloned
}

func cloneStrings(source []string) []string {
	if source == nil {
		return nil
	}
	cloned := make([]string, len(source))
	copy(cloned, source)
	return cloned
}
