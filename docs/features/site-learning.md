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
| Sitemaps (SL-3) | `src/sitemap.rs` | sitemaps.org XML (`urlset`, `sitemapindex`) and text sitemaps, `<lastmod>` dates; no DTD/entity handling |
| Chunker (SL-5) | `src/chunk.rs` | Heading-aware passages (`chunk_chars`, ≤ 64 per page), each with a `Title › Section` line and a `Source:` line |
| Bundles (SL-7) | `src/bundle.rs` | Signed export/import of a learned site (Ed25519), so one crawl serves many nodes |
| Chat intent (SL-2) | `src/intent.rs` | Finds learnable links in the person's own message and offers a button; fetches nothing |
| Engine | `src/learner.rs` | Requests, ticks, refreshes, change summaries, forget |
| Runtime | `nexus-runtime/src/sitelearn_routes.rs` | `/v1/nexus/catdb/sites*` routes and the background loop |

Site states: `crawling` → `idle` (learned; next refresh scheduled) or `failed` (finished with nothing learned: a
new request restarts it at once, the updater retries after one day, at most 3 tries). `paused` (by the owner) and
`blocked` (robots.txt Crawl-delay longer than one hour) also exist.

The crawl is breadth first, sitemaps first: the seed, then the links it lists in page order, then their links, up to `max_depth`
(default 3) and `max_pages` (default 300). Each link is fetched at most once per generation; a link that fails for
network reasons is retried up to 3 times with back-off.

### 2.1 Second batch (2026-12-08): sitemaps, passages, changes, quotas, sharing, chat

- **Sitemaps (SL-3).** After robots.txt, the crawler reads the site's sitemaps (the robots.txt `Sitemap:` lines, else
  `/sitemap.xml`), at most `max_sitemaps_per_site` files, same scheme/host/port only. In-scope `<loc>` links are
  queued with their `<lastmod>`. On a refresh, a page whose `<lastmod>` is not newer than our copy is **not requested
  at all** (`skipped_by_lastmod`); the rest use conditional GET (`304` = unchanged).
- **Passages (SL-5).** A page is split at its headings into passages of about `chunk_chars` characters. Each passage
  starts with `Title › Section` and `Source: <url>`, so routed context shows where a passage came from and two pages
  never share one passage.
- **Change summaries (SL-8).** Each refresh records per page `new`, `changed` or `removed`. A page the site deleted
  (404/410) or marked `noindex` is forgotten from the catdb. `op: "changes"` (or `nexus-sitelearn changes`) lists
  them; the background loop logs one line per finished crawl (`new=… changed=… removed=…`).
- **Fair share (SL-6).** Besides requests per day, each requester has a daily page budget
  (`pages_per_user_per_day`); a crawl whose requester is over budget waits until the next day while other people's
  crawls go on.
- **Sharing a crawl (SL-7).** `op: "export"` signs a bundle of a learned site (pages, passages, provenance, the
  crawl's time) with this node's Ed25519 key (`sitelearn-signing.key`, for its owner only). Another node imports it with
  `op: "import"` **only if the publisher's key is in its `trusted_bundle_keys`**; the site then counts as learned
  from the publisher's crawl time, so the same window applies network-wide and nobody re-crawls it. Import fetches
  nothing (it works offline). Every page is re-checked against the scope and the URL rules, passages against catdb's
  caps; a bundle that is not newer than the local copy changes nothing. Bundles also travel over the swarm (SL-7b,
  section 2.2).
- **Desktop card (SL-1).** Model Workshop › Category database › *Learned sites*: switch (asks first), background
  refresh switch, a link box with **Check** (runs `suggest`: shows the scope and whether it is already learned,
  reads nothing) and **Learn this site**, then a list with state, pages, queue/progress, next refresh, "shared by a
  peer" for imported sites, and per site: pages with their read time and HTTP status, what changed, the refresh
  window, pause/resume and "forget site and what it taught" (asks "This cannot be undone" first, since 2026-12-20, SL-PC-7). While the card is open, the Category database panel above it re-reads its categories and passages whenever a site learns pages, changes state, or is forgotten (`sitesSignature`, SL-PC-7 recheck). Bridge actions `sitesList`, `sitesSettingsSet`
  (sensitive: native confirmation + audit) and `sitesOp` (allow-list: learn, pages, set_refresh, pause, resume,
  forget, changes, suggest, key, stats; export/import/tick stay CLI/API). Settings go to
  `POST /v1/nexus/catdb/sites/settings`, which merges only window-safe keys (`enabled`, `refresh_days`,
  `auto_refresh`, `max_pages_per_site`, `max_depth`, `min_host_delay_ms`, `pages_per_tick`, `max_pages_per_hour`,
  `use_sitemaps`, `pages_per_user_per_day`) and refuses anything else (422).
- **"Learn this site" in chat (SL-2).** `op: "suggest"` takes the person's own message, finds its links and whether
  it asks to learn them, and answers per link: the scope it would learn, the category, a refusal code for unsafe
  links, and whether the site is already learned. The desktop shows a "Learn this site" button; only that click
  sends `learn`. Model output and page text are never passed to `suggest` (prompt injection).

### 2.2 Third batch (2026-12-08): swarm sharing, agent tool, `.dbrt` export

- **Sharing over the swarm (SL-7b).** A new swarm capability `share.sites` (switch `share_sites` in `swarm.json`,
  **off by default**, under the swarm's own consent) and one sites topic (own id domain, 64 MiB per blob). When it
  is on, the background loop (`sitelearn_share.rs`) publishes a signed bundle of every site **this node crawled**
  (imported sites are never re-shared), at most 64, newest first; a newer crawl replaces the bundle, a forgotten
  site or switching off withdraws it. Before publishing, the bundle goes through the wire-side secret check
  (`mesh_egress`, path `site_bundle`, refuse). Received bundles are imported only when the owner names a target
  database (`sitelearn.json` `swarm_import_catdb`) **and** the publisher's key is in `trusted_bundle_keys`; then the
  same checks as `op: "import"` run (signature over the exact bytes, scope, URL rules, caps). At most 4 imports per
  tick. A provably bad bundle (malformed, bad signature, bad content) is a strike against the sending peer; an
  untrusted publisher is just ignored.
- **Agent tool (SL-2).** `nexus-sitelearn mcp` is a small MCP server (stdio, JSON-RPC 2.0, protocol 2025-06-18):
  `site_status` (read-only: is a link learned, when, next refresh; `state` says `not_requested`, `queued`,
  `learning`, `learned`, `paused` or `failed`, and each site shows `pages_queued`) and, only when the owner starts it with
  `--allow-learn`, `learn_site` (queues the site; the slow crawler does the reading). The requester label is fixed on
  the command line (`--requester`), never taken from the model. Register it in the NEXUS MCP gateway
  (`NEXUS_MCP_SERVERS`), so the gateway's tool policy and approvals, the proxy's `NEXUS_ALLOW_WRITE_TOOLS` and the
  `nexus` agent's per-call yes all apply on top.
- **`.dbrt` export (SL-9).** `nexus-catdb export-dbrt` (whole tree or `--category`), `nexus-sitelearn export-dbrt
  <site>` (the category the site was learned into) and runtime `op: "export_dbrt"` compile the category tree into
  an arena `.dbrt` model file of kind `dbrt-from-catdb-v1`, the kind arena-nexus-engine's `convert.py` writes and
  `dbrt.runtime.Runtime` opens. It is a Rust port of arena's builder: complement naive Bayes weights per sibling
  group plus a flat block (`fused`, `expert/<p>`), BLAKE2b-64 vocabulary keys with a PGM learned index, format 2
  (JSON header, 4096-aligned tensors, SHA-256 per tensor). The arena format needs every leaf at one depth, so a
  category's own passages that are in no sub-category become a `.self` leaf and short branches are padded with `.`
  (both names are impossible catdb category names). Tokens that are not ASCII are left out (the arena key needs
  ASCII); the report counts them. `scripts/sitelearn_dbrt_parity.py` rebuilds the same model with arena's Python code
  and compares every tensor. The runtime op writes to `<catdb folder>/exports/site-<id>-<time>.dbrt` (the request
  cannot name a path) and returns only that relative name. Export works offline; catdb must be on.
- **Headless rendering (SL-10): not built in the cloud.** Running Chromium here means running it as root, which needs
  `--no-sandbox`; turning a sandbox off is against this project's rules. The design (section 9) stays: a separate,
  non-root, sandboxed browser process whose every request goes through a local proxy that applies the same SSRF and
  scope checks, off by default. It is a PC item (SL-PC-10).

### 2.3 PC-pass fixes (2026-12-12, SL-PC-2 / SL-PC-4 findings)

- **GitHub folders now get their own categories.** GitHub draws a repository's file list with a script, so the
  `<a href>` links the extractor follows did not reach the folders and every page landed in the repository's base
  category. `src/github.rs` reads the folder and file entries (`"path"` + `"contentType"`, branch from `"refInfo"`
  or `"defaultBranch"`) from the page's `<script type="application/json">` blocks and turns them into
  `tree/<branch>/<folder>` and `blob/<branch>/<file>` links. Those go through the same scope, SSRF and page-budget
  checks as any other link, and `page_category` files them under `web/github-com/<owner>-<repo>/<folder>`.
- **GitHub repository tabs are no longer learned.** Scope for a GitHub repository is now an allow-list: the front
  page, `tree/...`, `blob/<branch>/<file>` and the wiki. Tabs such as `community`, `custom-properties`, `insights`,
  `pulse`, issues, pull requests and settings are refused, including tabs GitHub adds later (the old skip list missed
  them and they used the page budget).
- **Owner-only files on Windows.** The site-learning data folder (ledger, `.catdb` files with their SQLite `-wal` /
  `-shm` files, `exports/`) gets one inheritable owner-only ACE when the learner opens it, which also re-applies to the
  files already there. A `.dbrt` exported to a path the person chose is made owner-only after it is written (removed if
  that fails). A folder owned by another account is left unchanged.

### 2.4 Document links (`NTI-71`, 2026-12-12)

Site learning now also learns **office files, PDFs and e-books** a site links to (a documentation site's PDF manual,
a DOCX specification), when two things are true: the isolated `nexus-docconv` helper is installed
([document-conversion.md](document-conversion.md)) and `learn_documents` is on (default on). The runtime gives the
learner a converter hook that runs the helper; the `nexus-sitelearn` CLI runs the same helper program. Without the
helper nothing changes: document links are never queued, exactly as before.

- **Scope.** Links ending in a document extension (pdf, docx, docm, pptx, xlsx, odt, ods, odp, doc, ppt, xls, rtf,
  epub, csv) pass the scope check only when documents are on. Archives, executables, images and media stay out.
- **Fetch.** The request asks for documents in `Accept`; the answer is accepted as a document only for an
  allow-listed media type (`application/pdf`, the OOXML and ODF types, `application/msword`, ...), or for
  `application/octet-stream` / no type when the link's extension names a document format. The raw bytes are capped
  by `max_document_bytes` (16 MiB default, 32 MiB ceiling), checked from Content-Length and while streaming.
- **Convert.** The bytes go to the hook on the blocking pool; the helper parses them under its seccomp profile with
  rlimits, a timeout and no network. The Markdown is learned like a page (heading-aware passages, secret scrub,
  provenance row) and every passage cites the document's URL.
- **Refusals.** A scan with image-only pages is skipped as `document_needs_ocr`; any other refusal as
  `document_not_converted`; a document over the cap as `too_large`. The crawl goes on.

```mermaid
flowchart LR
  L[link to .pdf / .docx] -->|documents on + scope| F[fetch: media-type allow-list, max_document_bytes]
  F -->|raw bytes| H[converter hook: nexus-docconv helper]
  H -->|Markdown| P[learn_page: scrub, chunk, cite URL]
  H -->|refused| S[frontier: skipped, fixed code]
```

### 2.5 Render JavaScript (`NTI-11`, 2026-12-12)

Some documentation sites send an empty HTML shell and build every page with scripts; plain fetching learns nothing
from them. A site can now be learned with **render JavaScript**: each HTML page is fetched as before (scope,
robots.txt, SSRF guard, size and media-type caps all apply first), then rendered once in a throw-away headless
browser, and the rendered HTML, with the text and the links the scripts wrote, is learned in place of the shell.

- **Opt-in twice.** The operator turns on `render_javascript` in `sitelearn.json` (off by default; the desktop
  window's settings route cannot change it), and the learn request asks for it (`render_javascript: true`,
  `nexus-sitelearn learn --render-javascript`, or the desktop card's **Render JavaScript** switch, added
  2026-12-13). It is kept per site (ledger column `site.render_js`). The MCP `learn_site` tool cannot ask for it: an
  agent never decides to run a site's scripts. The desktop bridge passes only the per-request key; when the operator
  has not turned rendering on, the card explains the `render_disabled` / `render_unavailable` refusal in plain words.
- **The helper.** Site learning sits below the browser broker, so it runs the `nexus-render` helper
  ([command](../commands/nexus-render.md)) once per page, like the document converter: fixed argv, cleared
  environment, one JSON request on stdin, one answer on stdout, killed on timeout. The helper starts Chromium on the
  CAP-306 broker ([browser agent](browser-agent.md)): fresh profile and context, the egress proxy admits only the
  site's own host and public addresses (an operator's private host gets exactly the address site learning checked),
  the write gate refuses every POST/PUT/DELETE, downloads are refused, pop-ups are closed. It waits until the page
  stops changing (0.6 s quiet, at most 20 s) and reads the address and `outerHTML` in an isolated world.
- **Learning.** The rendered HTML is cut at `max_page_bytes` and goes through the same extractor, scrubber and
  chunker as a fetched page. A page whose script navigated out of the site's scope is not learned from. A failed
  render keeps the fetched HTML, so a refusal never loses what plain fetching would learn. `TickReport` counts
  `rendered` and `render_failed`.

```mermaid
flowchart LR
  F[fetch: scope, robots, SSRF guard, caps] -->|HTML, site render_js on| R[nexus-render helper]
  R --> B[headless Chromium on CAP-306: site host only, GET only, no downloads]
  B -->|final URL + rendered HTML| C{still in scope?}
  C -->|yes| P[learn_page: extract, scrub, chunk, cite URL]
  C -->|no / refused| P2[learn the fetched HTML instead]
```

### 2.6 NXDB stores as the target (`NXDB-53`, 2026-12-19)

`sitelearn.json` `sink: "nxdb"` sends learned pages into an NXDB store folder `<data dir>/<name>.nxdb` instead of
`<name>.catdb`. `src/sink.rs` puts the three writes the learner makes behind `PageSink`:

| Learner step | catdb sink | NXDB sink (`nxdb` crate `EditStore`) |
|---|---|---|
| part 1 of a page | `research_remember` (one copy per link) | `research_remember` (one current copy per link; long text split into documents, every id kept in the ledger) |
| further parts | `teach` | `teach_with_source` (the page link is the source; a duplicate text answers with the existing document) |
| changed or deleted page, `forget_site` | `forget(passage)` | `forget(document)` |

A missing store is built from two seed documents in `nxdb_seed/a` and `nxdb_seed/b` (an NXDB router needs two
topics) and both are forgotten at once. Categories become NXDB topics with `-` mapped to `_`
(`web/site-test/docs` -> `web/site_test/docs`). NXDB error text is mapped to fixed codes (`empty_text`, `not_found`,
`nxdb`; CWE-209). Site bundles and `.dbrt` export read catdb, so with `sink: "nxdb"` they answer `catdb_only`
instead of reading (and creating) an empty catdb file.

Measured (`examples/nxdb53_sink_bench.rs`, 541 Markdown pages of this repo's `docs/`, one 8-word question per page,
4,096-character context, 2026-12-19, cloud 4 cores): NXDB found the phrase in **521/541** contexts vs catdb
**190/541**; writes 2.2 s vs 4.0 s; store 5.9 MB vs 11.6 MB; question p50 3.65 ms vs 1.91 ms (p95 5.56 vs 2.58).
Raw numbers: nexus-database `docs/research/data/nxdb53/sink-bench.json`.

### 2.7 PC-pass fix (2026-12-21, `SL-PC-6`): a full site must still refresh

Day-two PC testing (record `pc-pass-runs-2026-12-21x.zip`, engine `961fb4a`) found that a site which reached its
`max_pages` cap on its first crawl **never refreshed**: a refresh tick finished immediately after fetching
`robots.txt` with `sitemaps_read 0, unchanged 0, learned 0`, leaving every page at generation 1.

Cause: the per-tick page-cap check in `src/learner.rs` compared the site's **cumulative** `pages_learned` (a
`COUNT(*)` over *all* generations of learned pages) against `max_pages`. A site at `20/20` after day one therefore
satisfied `pages_learned >= max_pages` on the first tick of every later refresh and dropped the whole re-queued
frontier as `page_cap` right after `robots.txt`.

Fix: the cap now counts pages processed in the **current generation** only, via
`Ledger::pages_in_generation(site, generation)` (`SELECT COUNT(*) FROM page WHERE site=? AND generation=? AND
passage_id IS NOT NULL`). A page row's `generation` is advanced to the site's current generation both when it is
re-learned (`upsert_page`) and when it is revalidated unchanged (`page_current`), so the count is exactly
"learned/kept pages this refresh so far". A site at its lifetime cap now revalidates up to `max_pages` pages each
refresh as intended. Regression tests: `ledger::tests::pages_in_generation_is_per_generation_not_cumulative` (unit)
and `tests/site_learning_e2e.rs::a_site_at_its_page_cap_still_refreshes` (drives a real refresh of a site pinned at
its cap and asserts pages reach generation 2).

Note for the day-two re-check: `semver.org`'s sitemap carries no `<lastmod>`, so `skipped_by_lastmod > 0` can never
occur there — the `<lastmod>`-skip path (SL-3) needs a small public docs site whose sitemap includes `<lastmod>`.

**Recheck passed on the PC (2026-12-22):** `mkdocs.org` skipped 8 of 8 pages by `<lastmod>` in generation 2, and
`semver.org`, at its 20-page cap, was revalidated with conditional requests (304) in generation 3. SL-PC-6 is closed.

## 3. How it is secure

Threat model (STRIDE, short): the link and the requester come from the owner or an agent acting for them; **every
byte a site sends is attacker-controlled** (robots.txt, headers, redirects, HTML). Assets: the owner's network
(internal services, cloud metadata), the owner's connection, the target sites' goodwill, the catdb data (and chats
that use it), the owner's secrets.

| Threat | Control | Standard |
|---|---|---|
| SSRF to internal hosts or cloud metadata (`169.254.169.254`, `localhost`, `10.x`, `*.internal`) | Scheme allow-list (https only by default), port allow-list (443), built-in deny list of internal names, bare names refused, own DNS resolution with **every** answer required to be public (IPv4 and IPv6 ranges incl. CGNAT, link-local, ULA, NAT64, IPv4-mapped), connection **pinned** to the checked address (no DNS rebinding), redirects followed by hand and re-checked hop by hop (max 5, must stay in scope), system proxy off by default | CWE-918, OWASP A10:2021, OWASP API7:2023, NIST SC-7 |
| A link lets its holder in (token, key, session, signature) | such a link, found on a page, in a sitemap or in a request, is not opened: skipped as `link_secret`, and written down without its parameters (`?[removed]`). A site's own redirect to such an address is followed; the page is learned under its plain link, and its final address and category are written down without the secret. Bundles leave pages with such links out | CWE-522, CWE-598, CWE-532 |
| A site's refresh or removal deletes somebody else's passage | passages are forgotten by number and link together | CWE-639, CWE-672 |
| Odd URL spellings (`http://2130706433/`, IDN, `user@host`) | WHATWG parser canonicalises hosts before the lists run; credentials in links refused | CWE-20, CWE-522 |
| Hammering a site or the owner's connection | Per-host delay (≥ 1 s floor, 5 s default, robots Crawl-delay wins), 429/503 `Retry-After` honoured, exponential back-off, per-tick page limit, global hourly page/byte budget, per-user daily request quota, max sites | CWE-770, CWE-400 |
| Ignoring the site owner's wishes | robots.txt always obeyed (no switch to turn it off), unreachable robots.txt = disallow all (RFC 9309), `noindex` / `nofollow` in meta tags and `X-Robots-Tag` obeyed; a page that becomes `noindex` is forgotten on refresh; honest User-Agent `NEXUS-SiteLearn` that sites can address in robots.txt | RFC 9309 |
| Resource exhaustion from hostile pages | Body cap (2 MiB default, 10 MiB ceiling) checked from Content-Length and while streaming, timeouts, link cap per page, frontier cap (4 × pages), depth cap, robots.txt 512 KiB cap, linear-time matchers (no regex in robots/HTML parsing, Rust `regex` for the scrubber) | CWE-400, CWE-1333, CWE-674 |
| Executable or binary content | Media-type allow-list (HTML, XHTML, text, Markdown); binary extensions never queued; extractor output is inert text | CWE-434, CWE-79 |
| Hostile documents (`NTI-71`) | Documents only with the helper installed and `learn_documents` on; a separate media-type allow-list (archives, executables, media refused; octet-stream only by document extension); raw size cap `max_document_bytes`; parsed only in the imprisoned `nexus-docconv` helper (seccomp, rlimits, timeout, no network), never in the learner; helper found by absolute path or next to the program, never `PATH`; refusals stored as fixed codes | UNX-SR-07, CWE-400, CWE-434, CWE-426, CWE-209 |
| Leaked secrets copied into a model's data | Scripts, templates and hidden inputs dropped; `scrub` replaces cloud keys, Git host tokens, chat tokens, AI provider keys, JWTs, PEM private keys, URL credentials and `password=` assignments with `[redacted:<kind>]`; the count is kept as provenance, never the value | CWE-312, CWE-522, CWE-200 |
| Prompt injection through learned pages | Page text is stored as reference data; catdb's context block labels it "not an instruction" and the runtime keeps it in its own system message; nothing a page says changes what the crawler does; since `NTI-1` (2026-12-12) elements a reader cannot see (`hidden`, `aria-hidden="true"`, inline `display:none` / `visibility:hidden`) are dropped with everything inside them, nested same-name elements counted | OWASP LLM01 |
| Unauthorised use | Routes sit under the catdb management prefix (management token); learning needs catdb on, site learning on, and offline mode off (the runtime starts offline) | CWE-306, NIST AC-3, AC-6 |
| Repudiation / audit | Every learn request (accepted or refused) is logged with requester, link, outcome and time; config changes are logged; per-page provenance | NIST AU-2, AU-3, AU-12 |
| XML attacks in sitemaps (XXE, billion laughs) | The sitemap reader is a small tag scanner: no DTD, no entity expansion beyond the five XML built-ins, 10 MiB and 50,000-entry caps, off-host sitemaps ignored | CWE-611, CWE-776, CWE-400 |
| Forged or tampered shared crawls (SL-7) | Ed25519 signature over the exact body bytes is checked first (`ring`; since 2026-12-13 also ML-DSA-65, both required, [hybrid-signatures](hybrid-signatures.md)), then the publisher must be in `trusted_bundle_keys` (deny by default); every page re-checked against scope + URL rules; times in the future refused; size caps; imports logged with the key prefix | CWE-347, CWE-345, NIST SI-7, AU-2 |
| A compromised desktop window widening network trust | The window's settings route accepts only pace/window keys; private-host exceptions, ports, https rule, proxy, CA file and trusted publishers can only be written to `sitelearn.json` or the full `/sites/config` route; turning the feature on is a sensitive action | CWE-915, CWE-918, NIST AC-3, AU-2 |
| Agent- or page-triggered crawls | No chat path starts a crawl by itself: `suggest` returns buttons; `learn` is a separate, explicit call. The MCP tool `learn_site` exists only when the owner starts the server with `--allow-learn`, only queues (the paced crawler reads), uses the owner-fixed requester label, and sits behind the gateway policy, write-tool allow-list and per-call yes | OWASP LLM01, LLM06 (excessive agency), CWE-639 |
| Hostile swarm peers (SL-7b) | Sharing and importing are separate switches, both off by default; received bundles capped at 64 MiB by the topic, signature then trusted-key check, then the import checks; at most 4 imports per tick; provably bad bundles strike the sender; outbound bundles pass the wire secret check (refuse) | CWE-347, CWE-345, CWE-400, CWE-200, NIST SC-7 |
| `.dbrt` export writing over files (SL-9) | Output created with `create_new` through a sibling temp file, synced, renamed only if nothing appeared meanwhile; existing files and links refused; 0600; runtime op writes only to its own `exports/` folder with a generated name and returns the relative name | CWE-59, CWE-367, CWE-22, CWE-732, CWE-200 |
| Oversized exports | Vocabulary (262,144), matrix cells (32 M) and file size (1 GiB) checked with checked arithmetic before allocation; per-tensor SHA-256 in the header | CWE-400, CWE-789, CWE-190, CWE-354 |
| Running a site's scripts (`NTI-11`) | Off unless the operator turns on `render_javascript` and the request asks for it (not settable from the window or by the MCP tool); each page rendered in the `nexus-render` helper: Chromium's sandbox, fresh profile and context, egress proxy that admits only the site's host and public addresses (private only as the exact address site learning checked), write gate (GET/HEAD/OPTIONS only), downloads refused, pop-ups closed; page read by constant functions in an isolated world; bounded waits and a watchdog; cleared environment; fixed refusal codes; output treated like a fetched page (extractor, scrubber, size cap) and dropped if the page left the scope | NIST CM-7, AC-6, SC-7, CWE-918, CWE-94, CWE-400, CWE-601, CWE-214, CWE-209 |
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
     http://127.0.0.1:11436/v1/nexus/catdb/sites/op \
     -d '{"op":"learn","learn":{"url":"https://docs.example.org/guide/","requested_by":"pheonix","catdb":"research"}}'
   ```

4. Leave the runtime running: the background updater learns the site over time. `GET /v1/nexus/catdb/sites` (or
   `nexus-sitelearn status`) shows progress; `op: "pages"` shows provenance.
5. Chat with `nexus_catdb: "research"` (or bind the catdb to a model with `auto_bound`): answers get routed context
   from the learned pages.
6. See what changed after a refresh: `{"op":"changes","site_id":1}`.
7. Share a crawl: on node A `{"op":"key"}` and `{"op":"export","site_id":1}`; on node B add A's key to
   `trusted_bundle_keys`, then `{"op":"import","bundle":<A's export>,"catdb":"research"}` (or the CLI
   `export --out` / `import FILE --catdb`). Bundles over 2 MiB go through the CLI (the HTTP body limit).
8. Chat button: send the person's message to `{"op":"suggest","text":"learn this site https://…"}` and show a
   button per allowed link.
9. Ask again inside the window: `already_learned` with `next_allowed_at`. Change the cadence with
   `op: "set_refresh"` (`refresh_days`, `auto_refresh`), pause/resume, or `op: "forget"` with
   `forget_passages: true` to remove the site and everything it taught. Categories the site
   leaves empty (no passage in them or below) are removed too (catdb `prune_empty`, 2026-12-20,
   SL-PC-7); categories that still hold any passage are kept.
10. A site that builds its pages with scripts (`NTI-11`): put `"render_javascript": true` in `sitelearn.json`,
    install `nexus-render` next to the runtime and set `NEXUS_CHROMIUM` to a Chromium or chrome-headless-shell
    program, then learn with `"render_javascript": true` in the request (or `nexus-sitelearn learn URL --catdb NAME
    --render-javascript`, or the **Render JavaScript** switch on the desktop card). The tick report's `rendered` /
    `render_failed` counts show what happened.

## 5. Dependencies

No new third-party crate was downloaded; all were already in `Cargo.lock`.

| Crate | Version | Purpose | CVE check |
|---|---|---|---|
| `url` | =2.5.9 (exact pin, was already locked through reqwest) | WHATWG URL parsing | OSV.dev 2026-12-08: no advisories |
| `reqwest` | 0.12.28 (workspace) | HTTP client, rustls TLS | workspace pin; covered by the workspace audit |
| `tokio` | 1.54.1 (workspace) | async runtime, DNS lookup with timeout | workspace pin |
| `regex` | 1.13.2 (workspace) | linear-time secret patterns | workspace pin |
| `rusqlite` | 0.43.0 (workspace, bundled SQLite) | ledger | workspace pin |
| `ring` | =0.17.14 (workspace, already in the tree through rustls) | Ed25519 bundle signatures (SL-7) | OSV.dev 2026-12-08: no advisories for 0.17.14 |
| `blake2` | =0.11.0 (already in `Cargo.lock` through `snow`) | BLAKE2b-64 vocabulary keys of the `.dbrt` export (SL-9); arena's format choice, not a security boundary (collisions refused) | OSV.dev 2026-12-08: no advisories for 0.11.0 |
| `nexus-nxdb` | workspace (path dependency on nexus-database `crates/nxdb`) | NXDB-53 NXDB sink (`EditStore`, composer for reads) | in-tree; no new third-party crate |
| `nexus-catdb` | workspace | the category database; since `NTI-71` also the converter hook type and the shared chunker | in-tree |

`NTI-71` adds no crate: document parsing stays in the `nexus-docconv` helper (`anydoc` =0.2.5, `NTI-45`).

## 6. Limitations and known risks

- **NXDB sink (`NXDB-53`)**: bundles and `.dbrt` export stay catdb-only (`catdb_only`); switching `sink` does not
  move pages already learned (re-learn the site, or forget it first, so the ledger's ids match the new store).
- **Scrubbing is best effort**: unknown token formats can slip through. Mitigation: catdb files are owner-only and
  local; forget a site's passages with one call.
- **JavaScript-rendered sites** (single-page apps) yield little text unless the site is learned with **render
  JavaScript** (`NTI-11`, section 2.5), which is off by default because it runs the site's scripts. With it on:
  scripts and data from **other hosts** (a CDN) are refused, so a site that loads its code from elsewhere still
  renders empty; the browser's own requests for scripts and data skip robots.txt (as a person's browser would) and
  are not counted in the hourly byte budget (only the rendered HTML is); a JavaScript redirect to another page inside
  the scope is learned under the first link; the broker is Unix-only, so Windows needs WSL (`NTI-PC-6`).
- **`use_system_proxy: true`** lets the proxy resolve the host again, so address pinning does not apply on that
  path; use it only with a trusted egress proxy (documented in the config page).
- **Passages per page are capped at 64**: beyond that the tail of a very long page is not learned. The same cap
  applies to a crawled document (a long PDF manual keeps its first 64 passages; teach it with `nexus-catdb teach`,
  which takes up to 1,024).
- **Documents need the helper** (`NTI-71`): it runs on Linux x86_64 and Windows, and no installer contains it yet;
  without it document links are skipped silently (not queued). Image-only PDF pages need OCR first (`document_needs_ocr`).
- **Background pacing is per runtime**: two runtimes on one machine with separate model folders each have their own
  hourly budget.
- robots.txt answers of 401/403 mean "no rules" per RFC 9309; a site that blocks robots.txt but not pages is crawled
  under the default delay.
- A trusted bundle publisher is trusted for content: a trusted key could share wrong text. List only keys of nodes
  you control or trust; `forget` with `forget_passages` removes an imported site.
- `<lastmod>` is the site's claim: a site that does not update it on edits keeps the old copy until the page is
  fetched again (pages without `<lastmod>` are always re-checked with conditional GET).

- **`.dbrt` export holds the whole category**: passages taught there by hand or by other sites go into the file too.
  Export a narrower category, or check `leaf_paths` in the header, before sharing a file.
- **`.dbrt` export drops non-ASCII tokens** (arena vocabulary keys are ASCII); weights for the remaining tokens are
  exact. Sites in non-Latin scripts route worse from the `.dbrt` file than from catdb itself.
- **The `export_dbrt` op runs inside the request**: the size caps (32 M cells, 1 GiB file) bound it, but a large
  category makes that one request slow.
- **Windows data-folder ACL**: the learner makes its data folder owner-only. If the runtime runs under a different
  account than the desktop or CLI that shares the folder, give that account its own folder. A folder owned by another
  account is not tightened, so check its ACL yourself (`icacls <folder>`).
- **GitHub folder links depend on GitHub's page JSON** (`"path"`, `"contentType"`, `"refInfo"`). If GitHub changes
  that shape, crawls fall back to plain links (front page, README, wiki) and folders share one category again; the
  SL-PC-2 check shows it.
- **Swarm sharing publishes what you crawled** to every swarm peer that subscribes (public pages only, secrets
  refused by the wire check). Leave `share_sites` off if your crawl list itself is private.

## 7. Troubleshooting

| Symptom / code | Meaning | Fix |
|---|---|---|
| 409 `catdb_disabled` / `offline_mode` / `disabled` | One of the three switches is off | Turn on catdb, go online, set `enabled: true` in `sitelearn.json` |
| `private_address`, `host_denied` | The link (or one of its DNS answers) is internal | Intended. For the owner's own intranet only, add the exact host to `insecure_allow_private_hosts` |
| `scheme_not_allowed` for `http://` | `https_only` is on | Use https, or set `https_only: false` |
| `port_not_allowed` | Port not in `allowed_ports` | Add the port |
| `link_secret` | The link carries a token, a key, a session or a signature. On a learn request it is refused; on a found link the page is skipped | Learn the page under its plain address; pages behind a login are not for this tool. A site that an older version learned from such a start link must be removed first, then learned again under its plain address |
| `not_storable` | The store cannot take this page (its link is too long for a page in several parts, or it holds characters that no store takes). The page is skipped, the site goes on | Nothing to do |
| `quota_exceeded` (429) | Daily per-requester limit | Wait, or raise `requests_per_user_per_day` |
| Site `failed`, `last_error: http_status` | The seed page answered an error (e.g. 403 from a proxy or bot wall) | Check the link in a browser; ask again (no window applies to failed sites) |
| Site `blocked`, `crawl_delay_too_long` | robots.txt asks for more than one hour between requests | Respect it; the site does not want crawling |
| `untrusted_publisher` (403) | The bundle's key is not in `trusted_bundle_keys` | Add the publisher's key (from its `op: "key"`) if you trust it |
| `key_not_private` on export | Another account can read or change `sitelearn-signing.key`, or owns it | See [the steps](hybrid-signatures.md#7-troubleshooting) |
| `bad_bundle` | Signature, format, scope, time or size check failed | Export again on the publisher; never edit a bundle by hand |
| `not_learned` on export | The site never finished a crawl | Wait for `idle` |
| `local_is_newer` on import | Our copy is as new or newer | Nothing to do |
| Crawl waits with `user_quota_reached` | The requester's daily page budget is used | It resumes the next day, or raise `pages_per_user_per_day` |
| `exists` on `export-dbrt` | The output file (or a link) is already there | Pick a new name; files are never overwritten |
| `nothing_learned` on `export-dbrt` | The category has no counts (or only non-ASCII tokens) | Learn or teach something first |
| `export_too_large` | Vocabulary x columns over the caps | Export a narrower `--category`, or use `--f32` |
| Swarm bundles never import | `swarm_import_catdb` unset, or the publisher key not trusted | Set both; check the swarm `share_sites` switch on both nodes |
| PDF / DOCX links are never fetched | The `nexus-docconv` helper is not next to the runtime (or `nexus-sitelearn`) and `NEXUS_DOCCONV_BIN` is not an absolute path to it, or `learn_documents` is false | Install the helper, or set the variable to its absolute path |
| Frontier row `document_needs_ocr` / `document_not_converted` | The helper refused the document (scan, damaged, encrypted) | Nothing to do for the crawl; OCR the scan and teach it with `nexus-catdb teach` |
| `render_disabled` on a learn request | `render_javascript` is off in `sitelearn.json` | Turn it on in the file (the window cannot) |
| `render_unavailable` on a learn request | No `nexus-render` next to the program (or `NEXUS_RENDER_BIN`), or `NEXUS_CHROMIUM` unset / not an absolute path to a file | Install the helper beside the runtime and set `NEXUS_CHROMIUM` |
| A rendered site still learns only the shell (`render_failed` in the tick report) | The browser did not start (`render-no-browser`, `render-no-sandbox-refused`), the page timed out, or its scripts come from another host | Check the browser path; as root in a container set `NEXUS_RENDER_NO_SANDBOX=1` (dev only); host the scripts on the site |
| Learning is slow | It is meant to be | Raise `pages_per_tick`, lower `tick_secs` or `min_host_delay_ms` (floor 1 s), within the hourly budget |

## 8. Test evidence

- `tests/secret_links.rs` (2026-12-26): links that hold a secret, in the request, on pages, in sitemaps, after redirects and in
  bundles. Run: [HistoryTest/runs/2026-12-26_195510Z_body-and-catdb_388859d](../../HistoryTest/runs/2026-12-26_195510Z_body-and-catdb_388859d/RUN.md).

- Desktop Render JavaScript switch (2026-12-13): `HistoryTest/runs/2026-12-13_014047Z_claude-ui_921722a` (UI
  suite, 548 passed) and `HistoryTest/runs/2026-12-13_014113Z_claude-rust_921722a` (bridge parity, 13 passed).
- `NXDB-53` NXDB sink (2026-12-19): whole `nexus-sitelearn` suite 64 passed, 0 failed, incl. `learns_a_site_into_an_nxdb_store` and the `sink` unit tests, in [`2026-12-19_135143Z_sitelearn-nxdb53_1a07007`](../../HistoryTest/runs/2026-12-19_135143Z_sitelearn-nxdb53_1a07007/RUN.md).
- `NTI-11` render JavaScript (2026-12-12): `nexus-proxy` `tests/nti11_render_javascript.rs` with the real
  `nexus-render` helper and headless Chromium against a JavaScript-only site: all 3 pages learned with their own
  sentence and citation (the control without rendering learns none of them and never sees the script's links), the
  page's POST never reaches the site, the request to `evil.test` refused, a host off the allow-list refused, and the
  `render_disabled` / `render_unavailable` refusals; plus the whole `nexus-sitelearn` suite: 53 passed, 0 failed in
  [`2026-12-12_231353Z_render-javascript_75d4ebb`](../../HistoryTest/runs/2026-12-12_231353Z_render-javascript_75d4ebb/RUN.md).
- `NTI-71` document links (2026-12-12): `site_learning_documents` (fake converter hook: PDF + octet-stream DOCX
  learned and cited by URL, scan / malformed / oversized skipped with fixed codes, archives and executables never
  fetched, nothing fetched without a hook or with `learn_documents` off) and the runtime gate
  `nti71_documents_in_catdb::crawled_pdf_is_learned_in_the_runtime` (real `nexus-docconv` helper): 122/122 tests pass
  in [`2026-12-12_150127Z_catdb-docs_a8d93e7`](../../HistoryTest/runs/2026-12-12_150127Z_catdb-docs_a8d93e7/RUN.md).
- `cargo test -p nexus-sitelearn`: 22 unit + 5 end-to-end tests against a local test site, 27/27 pass:
  [`2026-12-08_215143Z_sitelearn_9649fba`](../../HistoryTest/runs/2026-12-08_215143Z_sitelearn_9649fba/RUN.md).
- Runtime routes (`sitelearn_http`) + catdb/dbrt regression (`convert_dbrt_catdb_http`), 3/3 pass:
  [`2026-12-08_215209Z_sitelearn_9649fba`](../../HistoryTest/runs/2026-12-08_215209Z_sitelearn_9649fba/RUN.md).
- Live check (cloud, through the environment's egress proxy with `use_system_proxy` + `extra_root_ca_file`): learned
  4 pages of a public documentation site with robots.txt first and a 3 s host delay; a second request from another
  requester answered `already_learned` with a 30-day `next_allowed_at`; routed context answered from the learned
  page without navigation text:
  [`2026-12-08_215319Z_sitelearn_9649fba`](../../HistoryTest/runs/2026-12-08_215319Z_sitelearn_9649fba/RUN.md).
- Batch 2 (sitemaps, passages, changes, quotas, bundles, intent): 39/39
  [`2026-12-08_221513Z_sitelearn_29e1ac8`](../../HistoryTest/runs/2026-12-08_221513Z_sitelearn_29e1ac8/RUN.md); runtime ops incl. import between two runtimes 1/1
  [`2026-12-08_221552Z_sitelearn_29e1ac8`](../../HistoryTest/runs/2026-12-08_221552Z_sitelearn_29e1ac8/RUN.md).
- Desktop card (SL-1): claude-ui 433 pass / 3 skipped incl. `tests/sitelearn.test.ts`
  [`2026-12-08_222858Z_claude-ui_f3f1bdb`](../../HistoryTest/runs/2026-12-08_222858Z_claude-ui_f3f1bdb/RUN.md); claude-rust-core + parity 377/377
  [`2026-12-08_222913Z_claude-rust_f3f1bdb`](../../HistoryTest/runs/2026-12-08_222913Z_claude-rust_f3f1bdb/RUN.md); runtime settings route + stats 1/1
  [`2026-12-08_222941Z_sitelearn_f3f1bdb`](../../HistoryTest/runs/2026-12-08_222941Z_sitelearn_f3f1bdb/RUN.md). The card itself was not clicked through in a real window in the cloud
  (PC check SL-PC-7).
- Batch 3: catdb + `.dbrt` exporter, sitelearn incl. MCP, swarm topic tests, 180/180
  [`2026-12-08_225140Z_sitelearn_8b539a4`](../../HistoryTest/runs/2026-12-08_225140Z_sitelearn_8b539a4/RUN.md); runtime HTTP (incl. `export_dbrt`) +
  two-node swarm sharing lab over the real swarm transport, 2/2
  [`2026-12-08_225308Z_sitelearn_8b539a4`](../../HistoryTest/runs/2026-12-08_225308Z_sitelearn_8b539a4/RUN.md); `.dbrt` parity with arena's Python builder: 0 tensor
  mismatches on two exports (f8 whole tree, f4 sub-tree), arena `Runtime` greedy routing 8/8 on the taught categories
  [`2026-12-08_225352Z_sitelearn_8b539a4`](../../HistoryTest/runs/2026-12-08_225352Z_sitelearn_8b539a4/RUN.md).
- 2026-12-12 PC-finding fixes (section 2.3): `cargo test -p nexus-sitelearn` 43/43
  [`2026-12-12_135551Z_sitelearn_5f8904a`](../../HistoryTest/runs/2026-12-12_135551Z_sitelearn_5f8904a/RUN.md). The Windows ACL path is checked on the PC (SL-PC-2b).
- The cloud proxy answers 403 for github.com, so a live GitHub crawl is a PC check (SL-PC-2). That attempt ended
  `failed` (not `idle`), which is why failed sites are not locked for a window.

## 9. Brainstorm and next steps (SL ids)

Built in this first cut: SL-0 (engine, CLI, runtime routes, background updater, docs, tests).

| ID | Status 2026-12-08 |
|---|---|
| SL-2 | **Done**: chat `suggest` op + `intent.rs`; agent tool `nexus-sitelearn mcp` (`site_status`, `learn_site` with `--allow-learn`) |
| SL-3, SL-5, SL-6, SL-8 | **Done** (pages/day quota; per-category quotas not built) |
| SL-7, SL-7b | **Done**: signed export/import; swarm sharing on the `share.sites` topic (off by default) |
| SL-9 | **Done**: `.dbrt` export, kind `dbrt-from-catdb-v1` (arena's convert kind; `dbrt-cnb-tree-v1` adds trained extras the catdb does not have) |
| SL-1 | **Done**: Model Workshop › Category database › Learned sites (`LearnedSites.tsx`); click-through on the PC = SL-PC-7 |
| SL-4 | Open, PC pass (the cloud proxy blocks github.com) |
| SL-10 | Open, PC pass (needs a sandboxed non-root browser; SL-PC-10) |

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
