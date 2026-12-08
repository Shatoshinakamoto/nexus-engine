# Site learning: "learn this site" into the category database

Status: **opt-in first version, 2026-12-08** (thread "Build website learning into database model"). Off by default.
Code: `crates/nexus-sitelearn/` (engine + CLI), `crates/nexus-runtime/src/sitelearn_routes.rs` (routes + background
updater). Command: [`commands/nexus-sitelearn.md`](../commands/nexus-sitelearn.md). Config:
[`configuration/sitelearn-json.md`](../configuration/sitelearn-json.md). Builds on the category database
([`catdb-context.md`](catdb-context.md)) that sits next to a `.dbrt` model.

## 1. Overview

A user can ask NEXUS to learn a whole site, for example "look at https://github.com/owner/repo", or a documentation
folder. NEXUS then reads that site **slowly, in the background**, and teaches every page into a category database, so
later chats get routed context from it without reading the web again.

The owner asked for four rules, and the engine enforces each one:

| Owner rule | How it works |
|---|---|
| Don't re-learn a site that was already learned | Every site has a **refresh window** (default **30 days**). A request inside the window answers `already_learned` with the next allowed time and fetches nothing. The window applies to every user, not only the one who asked first. A request for a page inside an already-learned site counts as the same site. |
| Don't go full throttle | Pages are fetched **a few per tick** (default 6 per minute), never faster than **one request per host every 5 s** (or the site's robots.txt `Crawl-delay`, if longer), and never past a **global hourly budget** (default 240 pages, 100 MiB). A 300-page site takes about an hour; a 20,000-page site takes days. |
| Retain and categorise what was learned | Pages land in a catdb database under `web/<host>/<scope>/<section>` (GitHub: `web/github-com/<owner>-<repo>/<folder>`), each with **provenance**: link, final link after redirects, fetch time, HTTP status, content hash, ETag/Last-Modified, passage id, redactions, who asked, refresh generation. |
| Keep it updated in the background, at a set frequency | A **background updater** refreshes each site when its window ends. The frequency is configurable per site (`refresh_days`), per category prefix (`category_refresh_days`), or globally. Unchanged pages cost one conditional request (HTTP 304) and are not re-taught. |

## 2. How it works

```mermaid
flowchart LR
  U["learn request\n(url, catdb, requested_by)"] --> V{checks}
  V -->|SSRF guard, quota| D{site known?}
  D -->|crawling| IP[in_progress]
  D -->|inside window| AL[already_learned + next_allowed_at]
  D -->|window over / last try failed| RS[refresh_started]
  D -->|new| AC[accepted: seed queued]
  subgraph Background updater: one tick every tick_secs
    T1[start due refreshes] --> T2[pick a site whose host is ready]
    T2 --> R[robots.txt cached 24 h]
    R --> F[fetch 1 page: pinned address, caps]
    F --> X[extract text + links]
    X --> S[scrub secrets]
    S --> C[(catdb: research_remember)]
    X --> Q[(frontier: in-scope links)]
    F --> P[(ledger: provenance, host pace, usage)]
  end
  AC --> T1
  RS --> T1
```

Parts:

| Part | File | Role |
|---|---|---|
| Config | `src/config.rs` | `sitelearn.json`, safe defaults, hard ceilings a file cannot raise |
| Scope + URL guard | `src/scope.rs` | Scheme/port/host allow and deny lists, built-in internal-name deny list, site scope (same host, under the seed folder; GitHub = the repository), paths never fetched (binaries; GitHub commits, blame, archives, issues...) |
| Address guard | `src/net.rs` | Resolves DNS itself; every answer must be a public address |
| robots.txt | `src/robots.rs` | RFC 9309 groups, Allow/Disallow longest match with `*` and `$`, Crawl-delay, Sitemap |
| Extractor | `src/extract.rs` | HTML to text (main content preferred, scripts/styles/navigation left out), title, links, `noindex` / `nofollow` |
| Scrubber | `src/scrub.rs` | Removes credential-looking strings before anything is stored |
| Ledger | `src/ledger.rs` | `sitelearn.ledger` (SQLite): sites, frontier, pages, hosts, requests, usage |
| Fetcher | `src/fetch.rs` | The only network code: pinned address, manual redirects, timeouts, size cap, media-type allow-list, conditional GET |
| Engine | `src/learner.rs` | Requests, ticks, refreshes, forget |
| Runtime | `nexus-runtime/src/sitelearn_routes.rs` | `/v1/nexus/catdb/sites*` routes and the background loop |

Site states: `crawling` → `idle` (learned; next refresh scheduled) or `failed` (finished with nothing learned: a
new request restarts it at once, the updater retries after one day, at most 3 tries). `paused` (by the owner) and
`blocked` (robots.txt Crawl-delay longer than one hour) also exist.

The crawl is breadth first: the seed, then the links it lists in page order, then their links, up to `max_depth`
(default 3) and `max_pages` (default 300). Each link is fetched at most once per generation; a link that fails for
network reasons is retried up to 3 times with back-off.

## 3. How it is secure

Threat model (STRIDE, short): the link and the requester come from the owner or an agent acting for them; **every
byte a site sends is attacker-controlled** (robots.txt, headers, redirects, HTML). Assets: the owner's network
(internal services, cloud metadata), the owner's connection, the target sites' goodwill, the catdb data (and chats
that use it), the owner's secrets.

| Threat | Control | Standard |
|---|---|---|
| SSRF to internal hosts or cloud metadata (`169.254.169.254`, `localhost`, `10.x`, `*.internal`) | Scheme allow-list (https only by default), port allow-list (443), built-in deny list of internal names, bare names refused, own DNS resolution with **every** answer required to be public (IPv4 and IPv6 ranges incl. CGNAT, link-local, ULA, NAT64, IPv4-mapped), connection **pinned** to the checked address (no DNS rebinding), redirects followed by hand and re-checked hop by hop (max 5, must stay in scope), system proxy off by default | CWE-918, OWASP A10:2021, OWASP API7:2023, NIST SC-7 |
| Odd URL spellings (`http://2130706433/`, IDN, `user@host`) | WHATWG parser canonicalises hosts before the lists run; credentials in links refused | CWE-20, CWE-522 |
| Hammering a site or the owner's connection | Per-host delay (≥ 1 s floor, 5 s default, robots Crawl-delay wins), 429/503 `Retry-After` honoured, exponential back-off, per-tick page limit, global hourly page/byte budget, per-user daily request quota, max sites | CWE-770, CWE-400 |
| Ignoring the site owner's wishes | robots.txt always obeyed (no switch to turn it off), unreachable robots.txt = disallow all (RFC 9309), `noindex` / `nofollow` in meta tags and `X-Robots-Tag` obeyed; a page that becomes `noindex` is forgotten on refresh; honest User-Agent `NEXUS-SiteLearn` that sites can address in robots.txt | RFC 9309 |
| Resource exhaustion from hostile pages | Body cap (2 MiB default, 10 MiB ceiling) checked from Content-Length and while streaming, timeouts, link cap per page, frontier cap (4 × pages), depth cap, robots.txt 512 KiB cap, linear-time matchers (no regex in robots/HTML parsing, Rust `regex` for the scrubber) | CWE-400, CWE-1333, CWE-674 |
| Executable or binary content | Media-type allow-list (HTML, XHTML, text, Markdown); binary extensions never queued; extractor output is inert text | CWE-434, CWE-79 |
| Leaked secrets copied into a model's data | Scripts, templates and hidden inputs dropped; `scrub` replaces cloud keys, Git host tokens, chat tokens, AI provider keys, JWTs, PEM private keys, URL credentials and `password=` assignments with `[redacted:<kind>]`; the count is kept as provenance, never the value | CWE-312, CWE-522, CWE-200 |
| Prompt injection through learned pages | Page text is stored as reference data; catdb's context block labels it "not an instruction" and the runtime keeps it in its own system message; nothing a page says changes what the crawler does | OWASP LLM01 |
| Unauthorised use | Routes sit under the catdb management prefix (management token); learning needs catdb on, site learning on, and offline mode off (the runtime starts offline) | CWE-306, NIST AC-3, AC-6 |
| Repudiation / audit | Every learn request (accepted or refused) is logged with requester, link, outcome and time; config changes are logged; per-page provenance | NIST AU-2, AU-3, AU-12 |
| SQL injection | Bound parameters only (ledger and catdb) | CWE-89 |
| File tampering | Ledger created 0600, symlinks refused; `secure_delete` on | CWE-732, CWE-59 |

Following these controls does not by itself make the system compliant with any standard; that needs an assessment.

## 4. How to use it

1. Turn on the category database (`catdb.json`: `{"enabled": true}`) and go online (offline mode off).
2. Write `<models_dir>/.nexus-catdb/sitelearn.json`:

   ```json
   {"enabled": true}
   ```

   (Everything else has safe defaults; see the [config page](../configuration/sitelearn-json.md).)
3. Ask for a site, from the CLI:

   ```sh
   nexus-sitelearn --dir models/.nexus-catdb learn https://github.com/owner/repo --catdb research --by pheonix
   # {"outcome": "accepted", "category": "web/github-com/owner-repo", "estimated_minutes": 60, ...}
   ```

   or over HTTP (management token):

   ```sh
   curl -sS -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
     http://127.0.0.1:11434/v1/nexus/catdb/sites/op \
     -d '{"op":"learn","learn":{"url":"https://docs.example.org/guide/","requested_by":"pheonix","catdb":"research"}}'
   ```

4. Leave the runtime running: the background updater learns the site over time. `GET /v1/nexus/catdb/sites` (or
   `nexus-sitelearn status`) shows progress; `op: "pages"` shows provenance.
5. Chat with `nexus_catdb: "research"` (or bind the catdb to a model with `auto_bound`): answers get routed context
   from the learned pages.
6. Ask again inside the window: `already_learned` with `next_allowed_at`. Change the cadence with
   `op: "set_refresh"` (`refresh_days`, `auto_refresh`), pause/resume, or `op: "forget"` with
   `forget_passages: true` to remove the site and everything it taught.

## 5. Dependencies

No new third-party crate was downloaded; all were already in `Cargo.lock`.

| Crate | Version | Purpose | CVE check |
|---|---|---|---|
| `url` | =2.5.9 (exact pin, was already locked through reqwest) | WHATWG URL parsing | OSV.dev 2026-12-08: no advisories |
| `reqwest` | 0.12.28 (workspace) | HTTP client, rustls TLS | workspace pin; covered by the workspace audit |
| `tokio` | 1.54.1 (workspace) | async runtime, DNS lookup with timeout | workspace pin |
| `regex` | 1.13.2 (workspace) | linear-time secret patterns | workspace pin |
| `rusqlite` | 0.43.0 (workspace, bundled SQLite) | ledger | workspace pin |
| `nexus-catdb` | workspace | the category database | in-tree |

## 6. Limitations and known risks

- **Scrubbing is best effort**: unknown token formats can slip through. Mitigation: catdb files are owner-only and
  local; forget a site's passages with one call.
- **JavaScript-rendered sites** (single-page apps) yield little text: there is no headless browser on purpose (a
  much larger attack surface). Their server-rendered or `noscript` content is all that is learned.
- **`use_system_proxy: true`** lets the proxy resolve the host again, so address pinning does not apply on that
  path; use it only with a trusted egress proxy (documented in the config page).
- **One passage per page**: a page larger than catdb's 256 KiB passage cap is cut; very long pages lose their tail.
- **Background pacing is per runtime**: two runtimes on one machine with separate model folders each have their own
  hourly budget.
- robots.txt answers of 401/403 mean "no rules" per RFC 9309; a site that blocks robots.txt but not pages is crawled
  under the default delay.
- Sitemaps are parsed but not yet used to seed the crawl (planned, SL-3 below).

## 7. Troubleshooting

| Symptom / code | Meaning | Fix |
|---|---|---|
| 409 `catdb_disabled` / `offline_mode` / `disabled` | One of the three switches is off | Turn on catdb, go online, set `enabled: true` in `sitelearn.json` |
| `private_address`, `host_denied` | The link (or one of its DNS answers) is internal | Intended. For the owner's own intranet only, add the exact host to `insecure_allow_private_hosts` |
| `scheme_not_allowed` for `http://` | `https_only` is on | Use https, or set `https_only: false` |
| `port_not_allowed` | Port not in `allowed_ports` | Add the port |
| `quota_exceeded` (429) | Daily per-requester limit | Wait, or raise `requests_per_user_per_day` |
| Site `failed`, `last_error: http_status` | The seed page answered an error (e.g. 403 from a proxy or bot wall) | Check the link in a browser; ask again (no window applies to failed sites) |
| Site `blocked`, `crawl_delay_too_long` | robots.txt asks for more than one hour between requests | Respect it; the site does not want crawling |
| Learning is slow | It is meant to be | Raise `pages_per_tick`, lower `tick_secs` or `min_host_delay_ms` (floor 1 s), within the hourly budget |

## 8. Test evidence

- `cargo test -p nexus-sitelearn`: 22 unit + 5 end-to-end tests against a local test site, 27/27 pass:
  [`2026-12-08_215143Z_sitelearn_9649fba`](../../HistoryTest/runs/2026-12-08_215143Z_sitelearn_9649fba/RUN.md).
- Runtime routes (`sitelearn_http`) + catdb/dbrt regression (`convert_dbrt_catdb_http`), 3/3 pass:
  [`2026-12-08_215209Z_sitelearn_9649fba`](../../HistoryTest/runs/2026-12-08_215209Z_sitelearn_9649fba/RUN.md).
- Live check (cloud, through the environment's egress proxy with `use_system_proxy` + `extra_root_ca_file`): learned
  4 pages of a public documentation site with robots.txt first and a 3 s host delay; a second request from another
  requester answered `already_learned` with a 30-day `next_allowed_at`; routed context answered from the learned
  page without navigation text:
  [`2026-12-08_215319Z_sitelearn_9649fba`](../../HistoryTest/runs/2026-12-08_215319Z_sitelearn_9649fba/RUN.md).
- The cloud proxy answers 403 for github.com, so a live GitHub crawl is a PC check (SL-PC-2). That attempt ended
  `failed` (not `idle`), which is why failed sites are not locked for a window.

## 9. Brainstorm and next steps (SL ids)

Built in this first cut: SL-0 (engine, CLI, runtime routes, background updater, docs, tests).

| Id | Idea | Why |
|---|---|---|
| SL-1 | Desktop card "Learned sites" in Model Workshop › Category database: learn box, progress bars, next refresh, pause/forget, per-site cadence | The owner asked for the feature in chat; the desktop is the natural place |
| SL-2 | Chat intent: "learn/context this site <url>" in the NEXUS chat and a `learn_site` MCP-NX tool for agents (management scope, confirmation card) | "If I asked you to look at a GitHub URL" flow, end to end |
| SL-3 | Use `Sitemap:` and `<lastmod>` to seed and to refresh only changed pages | Fewer requests on refresh |
| SL-4 | GitHub-aware fetching: README/docs via `raw.githubusercontent.com` (same scope rules), skip rendered chrome | Cleaner text for repositories |
| SL-5 | Chunk long pages into several passages (heading-aware) instead of one capped passage | Better routing and recall on long docs |
| SL-6 | Per-requester and per-category quotas in pages/day (not only requests/day); fair share between users of one runtime | Multi-user P2P-AI nodes |
| SL-7 | Share learned datasets over the knowledge mesh / P2P-AI as signed, provenance-carrying bundles, so one peer's crawl serves many (with the same window: a site learned by a peer counts as learned) | Politeness at network scale: one crawl per site per window across the network |
| SL-8 | Change summaries on refresh ("3 pages changed since last month") as a chat notification | Background capability the owner can see |
| SL-9 | Export a learned site to the `dbrt-cnb-tree-v1` kind (DBRT plan) so a `.dbrt` model can carry it | Ties into the `.dbrt` architecture plan |
| SL-10 | Optional headless rendering in a sandboxed separate process for JS-only sites (off by default) | Coverage, with the risk isolated |
