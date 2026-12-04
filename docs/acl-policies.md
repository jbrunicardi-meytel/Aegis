# ACL Policies (Traffic Control)

ACL Policies is a Traffic Control section that blocks incoming requests before they reach your upstream services. Each ACL (access control list) is scoped to a set of hosts and blocks a request when it matches a **country**, a **URL path**, or a **client IP**. Every criterion supports its own independent exceptions.

ACL Policies are available in the Community Edition and are managed from the web console under **Traffic Control → ACL Policies**.

---

## Overview

An ACL policy answers one question: *should this request be blocked for this host?* It combines up to three blocking criteria and, optionally, per-criterion exceptions:

| Criterion | Matches on | Typical use |
|-----------|------------|-------------|
| Countries | Client geography (ISO 3166-1 alpha-2 codes, e.g. `RU`, `ES`) | Region-wide blocking |
| URLs | Request path (case-insensitive glob patterns) | Protecting admin panels, sensitive endpoints |
| IPs | Client IPv4/IPv6 address or CIDR range | Abusive networks, allowlisting office IPs |

Blocking criteria are combined with **OR**: a request is blocked when it matches *any* of them. An empty criterion never blocks — a policy with only `urls` set ignores countries and IPs entirely.

### Use cases

- Protecting WordPress admin areas (`/wp-admin*`, `/xmlrpc.php`) from probes.
- Blocking traffic from regions that should not reach an application.
- Denying abusive IP ranges while exempting a monitoring or partner host.
- Combining signals: block a region *or* a known bad IP range *or* sensitive paths, in a single policy.

---

## Managing ACLs in the console

Open **Traffic Control → ACL Policies** and click **Add ACL**. The editor dialog has three tabs:

### General

- **Name** — a short label shown in the policy list and in security events (for example, "Block admin probes").
- **Description** — an optional, longer explanation of why the ACL exists.

### Configuration

Define what gets blocked. Each criterion has its own input and its own **Add Exception** control:

- **Block Countries** — pick two-letter country codes from the searchable list.
- **Block URLs** — add path patterns such as `/wp-admin*` or `/xmlrpc.php`.
- **Block IPs** — add single addresses or CIDR ranges in the same list, for example `203.0.113.10` or `10.0.0.0/8`.

Exceptions are added the same way, one list per criterion. See [Exceptions are scoped per criterion](#exceptions-are-scoped-per-criterion) for what an exception does and does not exempt.

### Applied on

Select the hosts the ACL applies to:

- Pick from the list of routed websites (searchable), or type entries manually.
- Accepted host forms: an exact hostname (`api.example.com`), a subdomain wildcard (`*.example.com`), the catch-all `*`, or an IPv4 literal. IPv6 literals are accepted through the API but not through the console host input.
- At least one host is required before an ACL can be saved.

Policies are listed in the page and run **top to bottom**: earlier policies have higher priority. Use the arrows to reorder them.

---

## Configuration model

ACL Policies are stored inside the Traffic Control section configuration as the `acl_policies` key, so they can also be managed through the API:

```
GET /api/sections/traffic_control/config
PUT /api/sections/traffic_control/config
```

Example configuration:

```json
{
  "acl_policies": {
    "enabled": true,
    "policies": [
      {
        "id": "policy-1",
        "name": "Block admin probes",
        "description": "Protect wp-admin and xmlrpc",
        "enabled": true,
        "hosts": ["api.example.com", "*.example.com"],
        "block": {
          "countries": ["RU"],
          "urls": ["/wp-admin*", "/xmlrpc.php"],
          "ips": ["203.0.113.10", "10.0.0.0/8"]
        },
        "exceptions": {
          "countries": ["ES"],
          "urls": ["/wp-admin/health*"],
          "ips": ["192.168.1.10"]
        }
      }
    ]
  }
}
```

### Field reference

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `enabled` | boolean | Yes (section) | Master switch for ACL Policies. When `false`, no policy is evaluated. |
| `policies` | array | Yes (section) | Ordered list of policies. At most 100. |
| `policies[].id` | string | Yes | Unique identifier, at most 64 characters. Used in event `rule_id` values. |
| `policies[].name` | string | No | Display name, at most 128 characters. Falls back to "ACL Policy" in events when empty. |
| `policies[].description` | string | No | Free-form description, at most 512 characters. |
| `policies[].enabled` | boolean | Yes | Per-policy toggle. Disabled policies are skipped during evaluation. |
| `policies[].hosts` | array | Yes | Hosts the policy applies to: `*` (all), exact hostnames, or `*.domain` (subdomains only). At most 64 entries. |
| `policies[].block` | object | No | Blocking criteria: `countries`, `urls`, `ips`. Empty criteria never block. |
| `policies[].block.countries` | array | No | Two-letter country codes (uppercased on save). At most 256 entries. |
| `policies[].block.urls` | array | No | Path globs, each starting with `/` and at most 512 characters. At most 256 entries. |
| `policies[].block.ips` | array | No | IPv4/IPv6 addresses and CIDR ranges mixed in the same list. At most 256 entries. |
| `policies[].exceptions` | object | No | Exception criteria with the same shape as `block`. Each criterion only exempts its own block list. |

Invalid configurations are rejected by validation (both in the console and via the API). The previous `url_block` configuration key is no longer accepted and is rejected with HTTP 400.

---

## How evaluation works

For each request, Traffic Control runs its middleware in a fixed order. ACL Policies sit after the IP lists and Geo-Blocking, and before Rate Limiting:

```mermaid
flowchart LR
    A[Request] --> B{IP Whitelist}
    B -- whitelisted --> OK[Serve request]
    B -- miss --> C{IP Blacklist}
    C -- blocked --> B403[403 blacklisted]
    C -- miss --> D{Geo-Blocking}
    D -- blocked --> G403[403 geo-blocked]
    D -- miss --> E{ACL Policies}
    E -- blocked --> A403[403 acl-blocked]
    E -- no match --> F[Rate Limiting]
```

Practical consequences of this order:

- Client IPs on the **IP Whitelist** bypass the entire section, ACL Policies included. Whitelisted traffic is never ACL-blocked.
- ACL Policies only run on routes where Traffic Control is enabled, and only after the IP Blacklist and Geo-Blocking have allowed the request through.

### Host scoping

A policy only evaluates requests whose `Host` matches one of its entries. Host matching is case-insensitive and ignores the port and trailing dot. The wildcard `*.example.com` matches **subdomains only** — it does not match `example.com` itself, which must be listed explicitly. The catch-all `*` matches every host.

### Block criteria are ORed

Within a policy, the three criteria are independent and combined with OR. Criteria are checked in country → URL → IP order, and the first blocking criterion decides the `reason` recorded in the event. A policy with an empty criterion simply does not use it.

### Exceptions are scoped per criterion

An exception only exempts the *same* criterion's block list:

- A URL exception never exempts traffic from a country or IP block.
- An IP exception never exempts traffic from a country or URL block.
- A country exception never exempts traffic from a URL or IP block.

For example, with `block.ips: ["10.0.0.0/8"]` and `exceptions.ips: ["10.20.0.5"]`, that single address is exempt from the IP block — but it is still subject to the same policy's country and URL blocks, and to other policies.

### Multiple policies and ordering

Policies are evaluated in list order and the **first blocking policy wins**: once a policy blocks, later policies are not consulted for that request. When several ACLs could apply to the same host, order is what decides the outcome — put the most specific policies first.

### URL matching

- Patterns are **case-insensitive**: `/WP-ADMIN` and `/wp-admin` are treated the same, for both patterns and request paths.
- Patterns must start with `/` and are at most 512 characters.
- `*` is a glob wildcard. A **trailing `*` acts as a prefix match** and also crosses `/` separators: `/wp-admin*` matches `/wp-admin`, `/wp-admin/users.php`, and `/wp-admin/network/`.
- Matching applies to the request path only; **query strings are not evaluated**.
- The path is evaluated as received **and** after normalization (`path.Clean`), so patterns cannot be bypassed with `.`/`..` segments or duplicate slashes when the origin would normalize them anyway. For example, `/wp-admin*` also blocks `/wp-admin/../wp-admin/settings.php` and `//wp-admin`.

### IP matching

IPv4 and IPv6 addresses, as well as CIDR ranges of both families, can be mixed in the same list. IPs are matched against the resolved client IP.

### Country matching and fail-open

Country entries must be two-letter codes and are uppercased on save. Country evaluation **fails open**: when the client geography cannot be resolved — the MMDB database is not loaded, the client IP is private, or the lookup fails or returns no country — the country criterion does not block, and URL and IP criteria still apply. The same happens when the resolved country is empty. When this occurs, Aegis logs a `acl_country_geo_unavailable` debug entry so missing geo data can be diagnosed.

### Block response

A blocked request receives:

- **HTTP 403** with body "Access denied" (or the configured custom error page, if set).
- The response header **`X-Aegis-Traffic: acl-blocked`**.
- The `acl_blocked` counter in the Traffic Control section statistics.

---

## Observability

### Security events

Every ACL block is recorded as a Traffic Control event in the `section_events` table. No database migration is required; events use the existing event storage.

| Property | Value |
|----------|-------|
| Section | `traffic_control` |
| Event type | `acl_policies` |
| Action | `block` |
| Rule ID | `traffic-acl:<policy-id>` |
| Rule name | The policy name, or `ACL Policy` when empty |
| Score | 12 |
| Severity | `high` |
| Metadata `reason` | `acl_country_blocked`, `acl_url_blocked`, or `acl_ip_blocked` |
| Metadata `category` | `acl_policies` |

The event also carries the standard request context: host, method, path, client IP, country, user agent, request ID, and TLS fingerprint/ASN metadata when available.

### Where to see events

- **Security Events** — events appear under the Traffic Control section with the "ACL Policy" category, a magenta `ACL Policy` tag next to the rule, and a BLOCK action indicator.
- **Threat Logs** — filter by category "ACL Policy" to see only ACL blocks; matching entries show the `ACL Policy` tag alongside the rule.
- **Traffic Control Overview** — shows ACL Policies availability and status among the Traffic Control features.

---

## Limits

| Limit | Value |
|-------|-------|
| Policies per section | 100 |
| Hosts per policy | 64 |
| Entries per criteria list (block or exception) | 256 |
| URL pattern length | 512 characters |
| Policy `id` | Required, unique, at most 64 characters |
| Policy `name` | 128 characters |
| Policy `description` | 512 characters |

Exceeding any limit causes validation to fail with a descriptive 400 response; nothing is partially persisted.

---

## Best practices

- **Order deliberately.** Policies run top to bottom and the first block wins; put narrow, specific policies before broad ones.
- **Scope hosts explicitly.** List apex domains explicitly even when `*.domain` is present; avoid `*` unless the policy is meant to be global.
- **Prefer CIDR notation** over enumerating addresses for networks, including IPv6 ranges.
- **Anchor URL patterns.** Always start with `/` and use a trailing `*` only when prefix behavior is intended; remember matching is case-insensitive.
- **Test with the response header.** `curl -sI https://your-host/wp-login.php` should show `X-Aegis-Traffic: acl-blocked` when an ACL fires, and the event in Security Events identifies the policy ID and reason.
- **Do not rely on country criteria for strict geo enforcement.** Because country evaluation fails open when geo data is unavailable, use the Geo-Blocking section (which provides its own exceptions) when geography must be enforced deterministically, and treat ACL country entries as a supplementary signal.

---

## Limitations and risks

- **Country fail-open.** Unknown or unresolvable geography never triggers a country block (see [Country matching and fail-open](#country-matching-and-fail-open)). URL and IP criteria are unaffected.
- **Host scoping depends on Host-based routing.** Policies match the request's `Host` header. If requests reach Aegis with an unexpected `Host` value — or if your deployment does not route by hostname — host scoping may not behave as expected.
- **No regex.** URL matching is glob-based only (`path.Match` semantics plus trailing-`*` prefix matching). There is no regular expression support and no query string matching.
- **Case-insensitive by design.** URL patterns cannot distinguish casing; `/Admin` and `/admin` are equivalent.
- **Path normalization is part of matching.** Both the raw and the cleaned path are evaluated, so a pattern can match a request whose literal path differs from what the origin sees.
- **Events are written to `section_events`.** ACL blocks share the existing Traffic Control event storage and its retention; plan event storage capacity accordingly.
- **Runs only where Traffic Control runs.** Routes that disable Traffic Control skip ACL Policies entirely, and IP Whitelist entries bypass the section.

---

## Practical examples

### Protect WordPress admin and xmlrpc

Block admin probes on one site, keep the common AJAX endpoint reachable, and exempt a health path:

```json
{
  "id": "policy-wpadmin",
  "name": "Block admin probes",
  "enabled": true,
  "hosts": ["api.example.com"],
  "block": {
    "urls": ["/wp-admin*", "/xmlrpc.php"]
  },
  "exceptions": {
    "urls": ["/wp-admin/admin-ajax*", "/wp-admin/health*"]
  }
}
```

Result: `/wp-login.php` passes (not matched), `/wp-admin/users.php` is blocked with reason `acl_url_blocked`, `/wp-admin/admin-ajax.php` is allowed by the URL exception.

### Block an IP range while exempting a partner

Block an abusive network on every host, but let a monitoring host through:

```json
{
  "id": "policy-range",
  "name": "Block abusive range",
  "enabled": true,
  "hosts": ["*"],
  "block": {
    "ips": ["198.51.100.0/24", "2001:db8:abcd::/64"]
  },
  "exceptions": {
    "ips": ["198.51.100.7"]
  }
}
```

`198.51.100.7` is exempt from this IP block only. If a policy also blocked countries or URLs, the exception would not clear those.

### Block a country's traffic

```json
{
  "id": "policy-region",
  "name": "Block RU traffic",
  "enabled": true,
  "hosts": ["shop.example.com"],
  "block": {
    "countries": ["RU"]
  }
}
```

Traffic from `RU` to `shop.example.com` gets a 403 with reason `acl_country_blocked`. Traffic whose country cannot be resolved is **not** blocked by this policy (fail-open) — keep that in mind when MMDB loading is uncertain. A country exception (`exceptions.countries`) would cancel the block for that specific country code within this policy.

### Combine criteria in one policy

```json
{
  "id": "policy-combined",
  "name": "Block combined signals",
  "enabled": true,
  "hosts": ["api.example.com", "*.example.com"],
  "block": {
    "countries": ["CN", "RU"],
    "urls": ["/.env", "/.git*", "/vendor/phpunit*"],
    "ips": ["203.0.113.0/24"]
  }
}
```

A request is blocked if it comes from either country, **or** hits a sensitive path, **or** originates from the blocked range — whichever criterion matches first determines the recorded reason. Note that `api.example.com` is listed explicitly because `*.example.com` covers subdomains only.

### Multi-policy ordering

```json
{
  "acl_policies": {
    "enabled": true,
    "policies": [
      {
        "id": "policy-specific",
        "name": "Strict API lock-down",
        "enabled": true,
        "hosts": ["api.example.com"],
        "block": { "urls": ["/internal*"] }
      },
      {
        "id": "policy-broad",
        "name": "Global country block",
        "enabled": true,
        "hosts": ["*"],
        "block": { "countries": ["RU"] }
      }
    ]
  }
}
```

For `api.example.com`, the first policy runs before the broad one; for every other host only the second applies. Use the console arrows to keep the intended priority.
