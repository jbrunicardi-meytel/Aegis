package storage

import (
	"strings"
	"testing"
)

func TestTranslateMetadataBreakdownQueries(t *testing.T) {
	queries := map[string]string{
		"security metadata": `SELECT section, CASE WHEN action = 'pass' THEN 'allow' WHEN action = 'log' THEN 'detect' ELSE action END AS norm_action, rule_id, rule_name, COALESCE(metadata, '') AS raw_metadata, count(), toUnixTimestamp(max(timestamp)), COALESCE(SUM(score), 0), COALESCE(SUM(latency_ms), 0) FROM section_events WHERE timestamp >= ? AND section IN (?, ?) GROUP BY section, norm_action, rule_id, rule_name, raw_metadata`,
		"metadata key":      `SELECT CASE WHEN action = 'pass' THEN 'allow' WHEN action = 'log' THEN 'detect' ELSE action END AS norm_action, COALESCE(metadata, '') AS raw_metadata, count(), toUnixTimestamp(max(timestamp)), COALESCE(SUM(score), 0), COALESCE(SUM(latency_ms), 0) FROM section_events WHERE timestamp >= ? AND section = ? GROUP BY norm_action, raw_metadata`,
		"waf array":         `SELECT CASE WHEN action = 'pass' THEN 'allow' WHEN action = 'log' THEN 'detect' ELSE action END AS norm_action, COALESCE(metadata, '') AS raw_metadata, count(), toUnixTimestamp(max(timestamp)), COALESCE(SUM(score), 0), COALESCE(SUM(latency_ms), 0) FROM section_events WHERE timestamp >= ? AND section = 'waf_core' GROUP BY norm_action, raw_metadata`,
	}
	for name, query := range queries {
		translated := translateClickHouseToPostgresSQL(query)
		if strings.Contains(translated, "count()") {
			t.Errorf("%s: translated query still contains ClickHouse count(): %s", name, translated)
		}
		if !strings.Contains(translated, "COUNT(*)") {
			t.Errorf("%s: translated query missing COUNT(*): %s", name, translated)
		}
		if !strings.Contains(translated, "toUnixTimestamp(max(timestamp))") {
			t.Errorf("%s: translated query lost max(timestamp) expression: %s", name, translated)
		}
		if strings.Contains(translated, "?") {
			t.Errorf("%s: translated query still contains ? placeholders: %s", name, translated)
		}
		if !strings.Contains(translated, "COALESCE(SUM(score), 0)") || !strings.Contains(translated, "COALESCE(SUM(latency_ms), 0)") {
			t.Errorf("%s: translated query changed aggregate expressions: %s", name, translated)
		}
	}
}

func TestTranslateAnalyticsHealthAndSectionQueries(t *testing.T) {
	health := translateClickHouseToPostgresSQL(`SELECT toUnixTimestamp(max(timestamp)) FROM section_events WHERE section = 'traffic'`)
	if health != `SELECT toUnixTimestamp(max(timestamp)) FROM section_events WHERE section = 'traffic'` {
		t.Errorf("unexpected health query translation: %s", health)
	}

	sections := translateClickHouseToPostgresSQL(`SELECT section, count() FROM section_events WHERE timestamp >= ? AND section IN (?, ?) GROUP BY section`)
	if !strings.Contains(sections, "SELECT section, COUNT(*)") || !strings.Contains(sections, "$1") || !strings.Contains(sections, "$2") || !strings.Contains(sections, "$3") {
		t.Errorf("unexpected section detection query translation: %s", sections)
	}
	if strings.Contains(sections, "?") {
		t.Errorf("section detection query still contains ? placeholders: %s", sections)
	}
}

func TestTranslateTrafficSummaryRPSSubqueryKeepsPlaceholderOrder(t *testing.T) {
	query := `SELECT count(), (SELECT count() FROM section_events WHERE section = 'traffic' AND timestamp >= ?) FROM section_events WHERE section = 'traffic' AND timestamp >= ?`
	translated := translateClickHouseToPostgresSQL(query)
	if !strings.Contains(translated, `(SELECT COUNT(*) FROM section_events WHERE section = 'traffic' AND timestamp >= $1)`) {
		t.Errorf("unexpected RPS subquery translation: %s", translated)
	}
	if !strings.HasSuffix(translated, "timestamp >= $2") {
		t.Errorf("expected outer query to use $2 placeholder: %s", translated)
	}
	if strings.Contains(translated, "?") {
		t.Errorf("translated query still contains ? placeholders: %s", translated)
	}
}
