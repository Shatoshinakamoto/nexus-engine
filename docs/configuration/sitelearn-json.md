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

Reload: the file is read on every request and tick; no restart needed. Two routes write it: `POST
/v1/nexus/catdb/sites/config` (the whole file, management token) and `POST /v1/nexus/catdb/sites/settings` (the desktop
card: merges only `enabled`, `refresh_days`, `auto_refresh`, `max_pages_per_site`, `max_depth`, `min_host_delay_ms`,
`pages_per_tick`, `max_pages_per_hour`, `use_sitemaps`, `pages_per_user_per_day`; any other key is refused with 422).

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
| `use_sitemaps` | bool | `true` | | no | Read the site's sitemaps (robots.txt `Sitemap:` lines, else `/sitemap.xml`) to seed the crawl and skip unchanged pages by `<lastmod>` on refresh (SL-3) | Fewer requests to the site; sitemaps on other hosts are never read (CWE-918) |
| `max_sitemaps_per_site` | int | `10` | 0..=50 | no | Sitemap files read per site per generation (index files count) | CWE-400 |
| `chunk_chars` | int | `4000` | 500..=64000 | no | Target passage size when a page is split at headings (SL-5); at most 64 passages per page | none |
| `pages_per_user_per_day` | int | `2000` | 1..=100000 | no | Pages fetched per requester label per 24 h, across their sites (SL-6) | Fair share between users of one runtime (CWE-770) |
| `trusted_bundle_keys` | string list | `[]` | ≤256, each 64 hex chars (Ed25519 public key) | no | Publishers whose signed site bundles may be imported (SL-7). Empty = import nothing (this node's own key is always accepted) | Deny by default (NIST SI-7, CWE-345). A listed key is trusted for content: list only nodes you control or trust. Public keys are not secrets |
| `swarm_import_catdb` | string or null | `null` | catdb name `[a-z0-9_-]{1,48}` | no | Database that site bundles received over the swarm (`share_sites`, SL-7b) are imported into. `null` = received bundles are not imported | Deny by default: only bundles signed by `trusted_bundle_keys` are ever imported, after the same checks as `op: "import"`. A plain name, never a path (CWE-22) |
| `learn_documents` | bool | `true` | | no | `NTI-71`: follow links to office files, PDFs and e-books and learn them, converted by the isolated `nexus-docconv` helper. Has no effect (documents are never fetched) when the helper is not installed next to the runtime / CLI or named by an absolute `NEXUS_DOCCONV_BIN` | Documents are parsed only inside the imprisoned helper (UNX-SR-07). Set `false` to keep crawls to web pages only |
| `render_javascript` | bool | `false` | | no | `NTI-11`: lets a learn request ask for "render JavaScript" (`render_javascript: true` in the request, `--render-javascript` on the CLI). Each HTML page of such a site is also rendered by the `nexus-render` helper in a throw-away headless browser and the rendered HTML is learned. Needs the helper and `NEXUS_CHROMIUM` ([environment variables](environment-variables.md)); without them such requests are refused with `render_unavailable` | Off by default: rendering runs the site's own scripts (in Chromium's sandbox, a fresh profile, behind the broker's egress proxy that admits only the site's host and public addresses, writes and downloads refused). The desktop window's settings route cannot change it (owner-only, like the network-trust keys). NIST CM-7, CWE-918 |
| `sink` | string | `"catdb"` | `catdb`, `nxdb` | no | `NXDB-53`: where learned pages go. `catdb`: `<data dir>/<name>.catdb` (unchanged). `nxdb`: an NXDB store folder `<data dir>/<name>.nxdb`, created on first use (two seed documents, forgotten at once, because an NXDB router needs two topics); categories become NXDB topics (`-` becomes `_`). Site bundles (SL-7) and `.dbrt` export (SL-9) read catdb and are refused with `catdb_only` under `nxdb` | Any other value refuses the whole file (`bad_config`). The store path is built from the allow-listed database name, never from a request (CWE-22); NXDB checks topic syntax, text size and every partition read again (NIST SI-7). Recommended: `nxdb` when the pages are read by the NXDB composer (finds 521/541 page phrases vs catdb 190/541 at half the bytes) |
| `max_document_bytes` | int | `16777216` (16 MiB) | 1024..=33554432 (32 MiB) | no | `NTI-71`: raw download cap per document, checked from Content-Length and while streaming | CWE-400. Keep at or below the default unless a site's manuals are bigger |

Built-in deny list (cannot be removed): `localhost`, `*.localhost`, `*.local`, `*.internal`, `*.intranet`, `*.lan`,
`*.home.arpa`, `*.corp`, `metadata`, `metadata.google.internal`, `instance-data`, `*.in-addr.arpa`, `*.ip6.arpa`, and
any bare name without a dot. Every resolved address must be public regardless of names.

No value in this file is a secret; nothing here needs a secrets manager. The bundle signing **private** key is not in
this file: it is `sitelearn-signing.key` (PKCS#8, created 0600 on first use) next to the ledger; back it up like any
key and never share it.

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
  "use_system_proxy": false,
  "use_sitemaps": true,
  "max_sitemaps_per_site": 10,
  "chunk_chars": 4000,
  "pages_per_user_per_day": 2000,
  "trusted_bundle_keys": ["0000000000000000000000000000000000000000000000000000000000000000"],
  "swarm_import_catdb": null,
  "learn_documents": true,
  "max_document_bytes": 16777216,
  "render_javascript": false,
  "sink": "catdb"
}
```
