# `sitelearn.json` — site learning configuration

Feature: [`features/site-learning.md`](../features/site-learning.md). Code: `crates/nexus-sitelearn/src/config.rs`.

## Location, format, precedence, reload

- Location: `<models_dir>/.nexus-catdb/sitelearn.json` (next to the catdb databases and `sitelearn.ledger`). The CLI
  reads `--config <file>` or `<dir>/sitelearn.json`.
- Format: JSON object. Unknown keys are **refused** (`bad_config`), so a typo cannot silently weaken a limit, and there
  is deliberately no key to turn robots.txt off.
- A missing file means the defaults below, with `enabled: false`.
- Precedence for a site's refresh window: the request's `refresh_days` > the longest matching
  `category_refresh_days` prefix > `refresh_days`. Page and depth caps from a request can only be **lower** than the
  config.
- Reload: read on every route call and every background tick; no restart needed. `POST /v1/nexus/catdb/sites/config`
  writes the whole file atomically after validation.
- Size cap: 64 KiB.
- Also required: `catdb.json` `enabled: true` and runtime offline mode off.

## Keys

| Key | Type | Default | Allowed | Required | Description | Security impact (recommended) |
|---|---|---|---|---|---|---|
| `enabled` | bool | `false` | | no | Master switch | Deny by default (NIST AC-3). Keep off unless used |
| `refresh_days` | int | `30` | 1..=365 | no | Window: no re-learn on request inside it; background refresh after it | Longer = fewer requests to sites |
| `category_refresh_days` | map string→int | `{}` | ≤256 entries, valid category paths, 1..=365 | no | Per-category windows, e.g. `{"web/github-com": 7}` | none |
| `auto_refresh` | bool | `true` | | no | Background refresh when a window ends (per-site override exists) | none |
| `max_pages_per_site` | int | `300` | 1..=20000 | no | Page cap per site per generation | CWE-400 |
| `max_depth` | int | `3` | 0..=10 | no | Link depth from the seed | CWE-400 |
| `max_page_bytes` | int | `2097152` | 1024..=10485760 | no | Body cap per page | CWE-400 |
| `min_host_delay_ms` | int | `5000` | 1000..=3600000 | no | Minimum gap between two requests to one host; robots Crawl-delay wins when longer | Politeness; never below 1 s (CWE-770) |
| `pages_per_tick` | int | `6` | 1..=100 | no | Requests per background tick (all sites) | Spreads load over time |
| `tick_secs` | int | `60` | 5..=3600 | no | Seconds between ticks | none |
| `max_pages_per_hour` | int | `240` | 1..=3600 | no | Global page budget per hour | Protects the owner's connection (CWE-770) |
| `max_bytes_per_hour` | int | `104857600` | 1 MiB..=2 GiB | no | Global byte budget per hour | Same |
| `requests_per_user_per_day` | int | `20` | 1..=1000 | no | Learn requests per requester label per 24 h | Abuse limit (CWE-770) |
| `max_sites` | int | `100` | 1..=1000 | no | Sites kept in the ledger | CWE-400 |
| `timeout_secs` | int | `20` | 1..=120 | no | Request timeout (connect ≤ 10 s) | CWE-400 |
| `https_only` | bool | `true` | | no | Only `https://` links and redirects | Keep `true` (SC-8, TLS) |
| `allowed_ports` | int list | `[]` (= `[443]`, or `[80,443]` with `https_only: false`) | ≤16 ports, no 0 | no | Ports a link may use | Keep narrow (CWE-918) |
| `allow_hosts` | string list | `[]` | ≤512, `host` or `.domain` | no | If non-empty, only these hosts | Tightest setting for shared runtimes |
| `deny_hosts` | string list | `[]` | ≤512, same syntax | no | Hosts never fetched (added to the built-in list) | none |
| `insecure_allow_private_hosts` | string list | `[]` | ≤512, **exact** names only (no `.domain`) | no | **INSECURE — DEV ONLY**: hosts that may resolve to private/loopback addresses (tests, the owner's own intranet) | Each entry opens an SSRF path to that host; keep empty in production (CWE-918) |
| `extra_root_ca_file` | string or null | `null` | path ≤1024 chars, PEM ≤1 MiB | no | Extra trusted root CA (company proxy) | Adds trust; never disables certificate checks. Only add CAs you control |
| `use_system_proxy` | bool | `false` | | no | Send requests through `HTTPS_PROXY` | The proxy re-resolves the host, so address pinning does not apply; use only with a trusted egress proxy |

Built-in deny list (cannot be removed): `localhost`, `*.localhost`, `*.local`, `*.internal`, `*.intranet`, `*.lan`,
`*.home.arpa`, `*.corp`, `metadata`, `metadata.google.internal`, `instance-data`, `*.in-addr.arpa`, `*.ip6.arpa`, and
any bare name without a dot. Every resolved address must be public regardless of names.

No value in this file is a secret; nothing here needs a secrets manager.

## Complete annotated example

JSON has no comments; each line is explained in the table above.

```json
{
  "enabled": true,
  "refresh_days": 30,
  "category_refresh_days": {"web/github-com": 7, "web/docs-example-org": 90},
  "auto_refresh": true,
  "max_pages_per_site": 300,
  "max_depth": 3,
  "max_page_bytes": 2097152,
  "min_host_delay_ms": 5000,
  "pages_per_tick": 6,
  "tick_secs": 60,
  "max_pages_per_hour": 240,
  "max_bytes_per_hour": 104857600,
  "requests_per_user_per_day": 20,
  "max_sites": 100,
  "timeout_secs": 20,
  "https_only": true,
  "allowed_ports": [],
  "allow_hosts": [],
  "deny_hosts": ["tracker.example.net"],
  "insecure_allow_private_hosts": [],
  "extra_root_ca_file": null,
  "use_system_proxy": false
}
```
