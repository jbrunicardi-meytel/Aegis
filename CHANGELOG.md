# Changelog

All notable changes to Aegis are documented in this file. Releases published before this file existed are tracked through [Git tags](https://github.com/divinelabio/aegis/tags).

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **ACL Policies in Traffic Control:** per-host access control lists that block requests matching a country, URL path, or client IP (IPv4/IPv6 and CIDR), with per-criterion composite exceptions (country, URL, and IP conditions combined with OR), multi-host scoping (`*`, exact host, `*.domain` subdomains), case-insensitive URL glob matching, and ordered multi-policy evaluation where the first blocking policy wins. Country evaluation fails open when the client geography is unknown; URL and IP criteria always apply. Blocked requests return HTTP 403 with the `X-Aegis-Traffic: acl-blocked` header and emit Traffic Control events visible in Security Events and Threat Logs. See [docs/acl-policies.md](docs/acl-policies.md).
- Documentation: new [ACL Policies operator guide](docs/acl-policies.md) covering configuration, evaluation semantics, observability, limits, and examples, plus this changelog.

### Changed

- Security Events, Traffic Events and Threat Logs dashboards now reduce PostgreSQL load with bounded per-query timeouts and heavy-build concurrency limits, a short-lived cached unfiltered Security dashboard with concurrent request coalescing, section-aware health checks and empty-section skipping, SQL-side metadata breakdown aggregation, and a traffic-scoped RPS subquery. Filtered Traffic Events dashboard requests, including section filters, now bypass the cache. See [docs/analytics-query-optimization.md](docs/analytics-query-optimization.md).
- Security Events, Traffic Events and Threat Logs dashboards now default to the last 1 hour instead of 24 hours; longer windows remain available in the time selector.

### Fixed

- WAF Core rule-specific exclusions now take effect: exclusions with a Rule ID remove that rule (or the listed parameter targets) only for requests matching the configured paths/IPs, without disabling the rest of the engine. Previously these exclusions were stored but never applied, so matching traffic kept being blocked.
- ACL Policies: the country picker and composite exception editor now accept keyboard input. The policy modal is hidden while those dialogs are open so Carbon no longer keeps the underlying focus trap active and steals focus from their text fields.
- Traffic Control now validates a candidate section configuration before persisting it, so invalid ACL Policies are rejected with HTTP 400 without being written to the configuration store.
