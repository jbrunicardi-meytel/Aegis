package storage

import (
	"context"
	"strings"
	"testing"
)

func TestBuildTrafficEventsWhereDefaultsToTrafficSection(t *testing.T) {
	where, _, err := buildTrafficEventsWhere(TrafficEventsQuery{Window: "24h"})
	if err != nil {
		t.Fatalf("buildTrafficEventsWhere() error = %v", err)
	}
	if !strings.Contains(where, "section = 'traffic'") {
		t.Fatalf("buildTrafficEventsWhere() = %q, want traffic section filter", where)
	}
}

func TestCacheableTrafficEventsDashboardQueryRejectsFilters(t *testing.T) {
	if !cacheableTrafficEventsDashboardQuery(TrafficEventsQuery{Window: "24h", Interval: "1h", Limit: 50}) {
		t.Fatal("expected plain traffic dashboard query to be cacheable")
	}
	if cacheableTrafficEventsDashboardQuery(TrafficEventsQuery{Window: "24h", Section: "waf_core"}) {
		t.Fatal("expected section filter to bypass the traffic dashboard cache")
	}
}

func TestTrafficEventsCacheSkipsPartialDashboards(t *testing.T) {
	cache := &trafficEventsDashboardCache{}
	calls := 0
	load := func(context.Context, TrafficEventsQuery) (TrafficEventsDashboard, error) {
		calls++
		if calls == 1 {
			return TrafficEventsDashboard{Warnings: []string{"summary unavailable"}}, nil
		}
		return TrafficEventsDashboard{}, nil
	}
	query := TrafficEventsQuery{Window: "24h", Limit: 50}
	if _, err := cache.get(context.Background(), query, load); err != nil {
		t.Fatalf("first cache get error = %v", err)
	}
	if _, err := cache.get(context.Background(), query, load); err != nil {
		t.Fatalf("second cache get error = %v", err)
	}
	if calls != 2 {
		t.Fatalf("partial dashboard was cached: loader calls = %d, want 2", calls)
	}
}