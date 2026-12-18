package storage

import (
	"context"
	"time"
)

// analyticsQueryTimeout bounds a single analytics statement. Production 24h+
// dashboards still run unoptimized multi-second/ tens-of-seconds scans until
// Phase 2 lands, so the timeout must tolerate slow windows while still
// cancelling runaway queries.
const analyticsQueryTimeout = 2 * time.Minute

// analyticsQueryContext derives a bounded per-query context so a single runaway
// analytics statement cannot hold a database connection indefinitely.
func analyticsQueryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, analyticsQueryTimeout)
}

const analyticsDashboardConcurrency = 4

var analyticsDashboardSlots = make(chan struct{}, analyticsDashboardConcurrency)

// acquireAnalyticsDashboardSlot bounds how many heavy dashboard builds run at
// the same time, protecting the PostgreSQL connection pool. It returns a
// release function that must be called once when the build finishes.
func acquireAnalyticsDashboardSlot(ctx context.Context) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	select {
	case analyticsDashboardSlots <- struct{}{}:
		return func() {
			<-analyticsDashboardSlots
		}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
