# Analytics dashboard query optimization

This document describes the PostgreSQL CPU optimization plan for the **Security Events**, **Traffic Events** and **Threat Logs** dashboards. It records the analysis, the evidence collected from the code and production, and the phased plan.

> Status: **Phase 1 implemented** in this release; Phases 2–3 are proposed.

## Scope

| Dashboard | API endpoint | Backend entry point |
|-----------|--------------|---------------------|
| Security Events | `GET /api/security/dashboard` | `storage.GetSecurityAnalyticsDashboard` (`internal/infra/storage/security_analytics.go`) |
| Traffic Events | `GET /api/traffic-events/dashboard` | `storage.GetCachedTrafficEventsDashboard` → `GetTrafficEventsDashboardContext` (`internal/infra/storage/traffic_events.go`) |
| Threat Logs | `GET /api/logs` | `handlers.HandleLogs` → `storage.GetSecurityAnalyticsEvents` (`internal/infra/storage/security_analytics.go`) |

All analytics SQL is written in ClickHouse dialect and translated to PostgreSQL at the driver layer (`internal/infra/storage/postgres_analytics.go`), so any SQL change must remain compatible with both drivers.

## Findings

### Security dashboard

`GetSecurityAnalyticsDashboard` runs ~112 sequential queries per load, with no cache and no request context:

- Summary (1), timeseries (1), 7 global breakdowns, 3 metadata breakdowns (`categories`, `severities`, `signals`), anomaly score bands (1), events (1) and health (2).
- `getSecurityAnalyticsSourceBreakdowns` runs 6 sections × 16 specs = 96 sequential queries, even for sections with no events in the window.
- `getSecurityMetadataBreakdown` and `getSecurityMetadataKeyBreakdown` stream every row of the window (including `metadata`) into Go and run `json.Unmarshal` per row.
- Health runs an all-time `SELECT count(), max(timestamp) FROM section_events WHERE section IN (...)` without a time bound.
- Several JSON breakdowns call the PL/pgSQL function `jsonextractstring(...)` twice per row (key and label), which is not inlinable.

### Traffic Events dashboard

- 35 s TTL cache + singleflight exists only for the unfiltered view; any filter bypasses it.
- Breakdowns are a single SQL statement with 16 `UNION ALL` branches, each scanning `section_events` independently over the whole window.
- Summary includes an extra subquery counting all sections in the last minute only to compute RPS.
- Health runs an all-time `count()` over `section='traffic'`.

### Threat Logs

- The base query is bounded (`ORDER BY timestamp DESC LIMIT 251`).
- Filters on `severity`, `category` and free-text search are evaluated with `lower(JSONExtractString(metadata, ...)) LIKE '%…%'` over the whole window, forcing full window scans with per-row JSON extraction.

### Shared

- `internal/app/command_center.go` and `internal/sections/wafbasic/api.go` also call `GetWAFAnalyticsDashboard`, multiplying the load.
- `kpi_rollups.go` maintains `kpi_traffic_rollups_1m` and `kpi_security_rollups_1h` every minute (with a full backfill at startup), but no reader uses them. `AggregateTrafficRollups` also lacks a `section = 'traffic'` filter and overwrites closed buckets.

### Production evidence (`aegis_control`, PostgreSQL 18.7)

- `section_events`: ~3.63 GB (2.63 GB heap + 1.0 GB indexes), ~3.82 M live rows, average `metadata` width 355 bytes.
- Section distribution: `traffic` ~75.5 %, `waf_core` ~24.1 %, `traffic_control` ~0.4 %.
- Dashboard queries observed active for 15–47 seconds (`JSONExtractString(metadata,'host')` breakdowns, timeseries with `PERCENTILE_CONT`, full-row metadata streams), including duplicate identical queries running concurrently.
- `EXPLAIN` (no `ANALYZE`): summary/breakdowns use `idx_section_events_ts` + `Filter: section = ANY(...)`, JIT enabled (10–12 functions), PL/pgSQL `jsonextractstring` called per row.
- Index usage: `idx_section_events_ts` 174,885 scans / ~1.91 billion tuples read; `(section, timestamp)` ~200 M; `(section, action, timestamp)` ~244 M. `idx_section_events_action`, `idx_section_events_metadata_gin` (186 MB), `section_events_pkey` and `idx_section_events_id` had 0 scans (the last two are duplicates on `id`).
- PostgreSQL settings: `shared_buffers=128MB`, `work_mem=4MB`, `effective_cache_size=4GB`, `random_page_cost=4`, `max_parallel_workers_per_gather=2`, `jit=on` (`jit_above_cost=100000`), `max_connections=100`. Only `plpgsql` extension installed (no `pg_stat_statements`, no `pg_trgm`).

## Plan

### Phase 0 — Baseline and observability

- `pg_stat_statements` is not installed in production: either enable it (`shared_preload_libraries` + restart, requires approval) or baseline via `pg_stat_activity` sampling, `pg_stat_user_tables`/`pg_stat_user_indexes`, and a query counter at the driver wrapper (`postgres_analytics.go`).
- Capture per-endpoint baseline: queries/request, p95 latency, `idx_tup_read` of `idx_section_events_ts`, top query total execution time.

### Phase 1 — Quick wins (implemented)

1. **Bound health checks**: replace all-time `count(), max(timestamp)` with `max(timestamp)` only (index-only on `(section, timestamp)`), using `0`/`NULL` as empty indicator.
2. **Cache + singleflight for the Security dashboard**: same pattern as `traffic_events_cache.go`, TTL 30 s, keyed by window/interval/limit, only for unfiltered views; filtered views stay live. Partial dashboards with warnings are not cached. The Traffic Events cache also bypasses section-filtered requests and no longer caches partial dashboards.
3. **Request context and per-query timeout**: propagate `r.Context()`, use `QueryContext`/`QueryRowContext` with a bounded per-query timeout in Security/Traffic Events/Threat Logs paths. The initial 10 s per-query cap was too aggressive for the still-unoptimized 24 h/30 d queries in production (it cancelled slow queries and returned empty dashboards), so the per-query budget and handler budgets are 2 minutes, and the admin HTTP server's `write_timeout` (30 s in production) is extended for analytics dashboard endpoints to 2 minutes 30 seconds (the rest of the admin server keeps the configured timeout). The Security Events, Traffic Events and Threat Logs dashboards now default to the last 1 hour (UI and API handler default); 24 h+ windows remain selectable. Phase 2 should allow tightening these again.
4. **Skip empty sections**: one `GROUP BY section` query before `section_analytics`; only sections with events in the filtered window are expanded (reduces the 96 per-section queries to 16 per active section: ~32 with the two active sections observed in production).
5. **Aggregate metadata breakdowns in SQL**: replace full-row streaming in `getSecurityMetadataKeyBreakdown`, `getSecurityMetadataBreakdown` and `getWAFArrayMetadataBreakdown` with `GROUP BY` on distinct metadata values plus `count()`, `max(timestamp)`, `sum(score)`, `sum(latency_ms)`; array/value expansion still runs in Go once per distinct metadata group, preserving exact semantics and dual-driver compatibility.
6. **Traffic Events RPS subquery**: scope the current-RPS subquery to `section = 'traffic'`.
7. **Bounded concurrency**: cap concurrent heavy dashboard builds with a Go semaphore (4 slots) to protect `max_connections=100`. Note: the semaphore limits dashboard builds, not individual queries; a Traffic Events build fans out 6 concurrent queries, so pool sizing (`storage.analytics.max_open_conns`, default 25) should be validated together with the 4-slot cap.

**Acceptance criteria (Phase 1):**
- Security dashboard query count: 17 base queries + 16 per active section (49 with the two active sections observed in production, 33 with one active section, versus ~112 previously); Traffic Events ≤ 6 statements.
- No all-time `count()` queries in the three dashboards' health checks.
- No duplicate concurrent identical queries on cacheable Security/Traffic requests; partial dashboards are not cached.
- 24 h+ windows return complete data rather than being cancelled by the query timeout; Phase 2 latency targets are < 3 s (Security 24 h) and < 500 ms (filtered Threat Logs 24 h), to be measured on staging.
- Translator tests cover the new SQL shapes (`GROUP BY` metadata queries, `max(timestamp)` health queries, active-section query) and the Traffic Events cache predicates.

### Phase 2 — Consolidation and schema

1. **Single-pass window queries**: consolidate summary + timeseries + global breakdowns into one query using `GROUPING SETS` (or materialized CTE / `UNION ALL` over a materialized base), validated against the ClickHouse→Postgres translator. Target: Security ≤ ~10 queries/request, Traffic ≤ 6.
2. **Reduce multi-scan `UNION ALL`** in Traffic (16 branches) and WAF (14 branches) to a single base scan.
3. **Indexable metadata**: evaluate expression indexes on `(metadata::jsonb)->>'host'`, `'categories'`, `'severity'`, `'reason'`, etc. (created `CONCURRENTLY`); replace unindexed `LIKE '%…%'` predicates where the product allows. Consider a real `jsonb` column only with a controlled migration (2.6 GB heap rewrite).
4. **Percentiles**: decide whether to keep exact `PERCENTILE_CONT` or serve p95 from rollups/pre-aggregation.
5. **Rollups**: either retire the unused rollup worker/tables or fix it (`section='traffic'` filter, bounded backfill, upsert only open buckets) and use it for 7d/30d and summary/timeseries.
6. **Index cleanup** (`DROP INDEX CONCURRENTLY` after validating statistics): `idx_section_events_action`, `idx_section_events_metadata_gin` (unless used for search), `idx_section_events_id` (duplicate of PK).
7. **Shared endpoints**: apply the same optimizations to `GetWAFAnalyticsDashboard`, `GetTrafficAnalyticsDashboard` and their Command Center / wafbasic callers.
8. **Partitioning + retention (optional, last)**: partition `section_events` by range and drop old partitions instead of `DELETE FROM` every 6 h. Highest-risk item (3.6 GB migration).

**Acceptance criteria (Phase 2):** Security ≤ 10 queries/request, Traffic ≤ 6; p95 < 1.5 s at 24 h and < 5 s at 7d/30d; filtered Threat Logs 24 h p95 < 500 ms; measurable drop in `idx_section_events_ts` tuples read and PostgreSQL CPU/`total_exec_time`.

### Phase 3 — Operational tuning

- `ALTER ROLE ... SET jit=off` for the analytics role (measure before/after).
- Review `shared_buffers` (128 MB is low for the available data), `work_mem`, `random_page_cost` (SSD), `max_parallel_workers_per_gather`.
- Keep the Go connection pool bounded.

## Verification and rollout

- Add translator tests for every new SQL shape; keep tests for the ClickHouse driver if it remains supported.
- Compare `EXPLAIN (ANALYZE, BUFFERS)` on staging with representative volume (~3.8 M rows).
- Validate endpoint p95 and PostgreSQL CPU/I/O before/after; dashboard JSON contract must not change.
- Phase 1 is code-only (rollback = previous binary). Index changes always `CONCURRENTLY`; data migrations require approval and a maintenance window.

## Open decisions

1. Are all per-section breakdowns required by the UI/contract, or can the specimen list be trimmed?
2. Is ClickHouse still a supported target, or can the dialect/translator be simplified to PostgreSQL-only?
3. Should the rollup worker be retired or become the source for long windows?
4. Is 30–60 s staleness acceptable for cached dashboard views?
5. Should retention be per section (e.g. traffic 7 d, waf_core 30 d)?
