package admin

import "testing"

func TestIsAnalyticsDashboardPath(t *testing.T) {
	longRunning := []string{
		"/api/security/dashboard",
		"/api/security/dashboard/events/abc",
		"/api/traffic-events",
		"/api/traffic-events/dashboard",
		"/api/traffic-events/events",
		"/api/logs",
	}
	for _, path := range longRunning {
		if !isAnalyticsDashboardPath(path) {
			t.Errorf("isAnalyticsDashboardPath(%q) = false, want true", path)
		}
	}
	regular := []string{"/api/security/dashboard-other", "/api/traffic-eventsx", "/api/logs-export", "/api/config", "/"}
	for _, path := range regular {
		if isAnalyticsDashboardPath(path) {
			t.Errorf("isAnalyticsDashboardPath(%q) = true, want false", path)
		}
	}
}
