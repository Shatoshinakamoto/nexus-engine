# `nexus-sitelearn` — learn sites into a catdb database

Feature: [`features/site-learning.md`](../features/site-learning.md). Config:
[`configuration/sitelearn-json.md`](../configuration/sitelearn-json.md). Code:
`crates/nexus-sitelearn/src/bin/nexus_sitelearn.rs`.

## Synopsis

```
nexus-sitelearn --dir <catdb folder> [--config <sitelearn.json>] <command> [options]
```

Privileges: the normal user (never root). It reads and writes only `<dir>` (the `.catdb` files and
`sitelearn.ledger`, created 0600) and makes outbound HTTPS requests within the config's limits.

Output: JSON on stdout. Errors: one fixed code on stderr (`sitelearn: <code>`). Exit codes: `0` ok, `1` error, `2`
usage error. Environment variables: `NEXUS_DOCCONV_BIN` (`NTI-71`): the **absolute** path of the `nexus-docconv`
helper; when unset, the helper must sit in the same folder as `nexus-sitelearn`. A relative value is ignored and
`PATH` is never searched (CWE-426). With the helper found and `learn_documents` on in the config, links to office
files, PDFs and e-books are learned too (converted in the helper's isolated child process); without it they are
skipped. `NEXUS_RENDER_BIN`, `NEXUS_CHROMIUM` and `NEXUS_RENDER_NO_SANDBOX` (`NTI-11`): the `nexus-render` helper and the
browser for `--render-javascript` ([nexus-render](nexus-render.md)); same absolute-path rule. `HTTPS_PROXY` is used only
with `use_system_proxy: true`.

## Global options

| Option | Type | Default | Description |
|---|---|---|---|
| `--dir <path>` | path | required | Catdb folder, e.g. `models/.nexus-catdb` (created if missing) |
| `--config <path>` | path | `<dir>/sitelearn.json` | Config file; missing = defaults with learning **off** |

## Commands

### `learn <url>`

Asks to learn a site. Inside the site's refresh window it answers `already_learned` and fetches nothing; nothing is
fetched by `learn` itself apart from a DNS lookup (the crawl happens in `run` / the runtime's background updater).

| Option | Type | Default | Description |
|---|---|---|---|
| `<url>` | URL | required | Any page of the site; its folder is the scope (GitHub links: the repository) |
| `--catdb <name>` | `[a-z0-9_-]{1,48}` | required | Target catdb database (created if missing) |
| `--by <label>` | `[A-Za-z0-9_.@-]{1,64}` | `cli` | Requester (provenance + daily quota) |
| `--category <path>` | category path | `web/<host>/<scope>` | Where pages are taught |
| `--whole-host` | flag | off | Scope = the whole host instead of the link's folder |
| `--max-pages <n>` | int | config | Lower page cap for this site |
| `--max-depth <n>` | int | config | Lower depth cap |
| `--refresh-days <n>` | 1..=365 | config / category | This site's window |
| `--no-auto-refresh` | flag | off | No background refresh for this site |
| `--render-javascript` | flag | off | `NTI-11`: also render each page with JavaScript (sites that build their pages with scripts). Needs `render_javascript: true` in the config (else `render_disabled`), the `nexus-render` helper and `NEXUS_CHROMIUM` (else `render_unavailable`). Kept per site |

Outcomes: `accepted`, `already_learned` (with `next_allowed_at`), `in_progress`, `refresh_started`.

### `status`

Lists sites: scope, catdb, category, requester, status (`crawling`, `idle`, `failed`, `paused`, `blocked`), pages
learned, queued links, last/next refresh, last error code.

### `pages <site> [--limit N]`

Provenance rows of a site's pages (link, final link, title, fetch time, HTTP status, ETag/Last-Modified, content
SHA-256, passage id, number of redacted secrets, requester, generation). Default limit 50.

### `run [--forever]`

One background tick (default): start due refreshes, then fetch up to `pages_per_tick` pages at each host's pace,
waiting at most 80% of `tick_secs` for a host delay. `--forever` runs the updater loop until killed.

### `set-refresh <site> --days <n> [--no-auto-refresh]`

Changes a site's window and background refresh.

### `pause <site>` / `resume <site>`

Stops or restarts a site's crawl.

### `forget <site> [--forget-passages]`

Removes the site from the ledger; with `--forget-passages`, also forgets every passage it taught (exact catdb forget,
text overwritten on disk).

### `changes <site> [--generation N] [--limit N]`

What each refresh found: `{"summary": {generation, new, changed, removed}, "changes": [{generation, at, url, kind,
title}]}`. Without `--generation`, the summary is for the current generation and the list covers all (newest first,
`--limit` default 100, at most 10,000).

### `key`

Prints this node's bundle signing public key (`{"public_key": "<64 hex>"}`); creates `sitelearn-signing.key` (0600)
on first use. Give this key to nodes that should trust your bundles.

### `export <site> --out <file>`

Signs a bundle of a learned site (`nexus-site-bundle-v1`: pages, passages, provenance, crawl time; since 2026-12-13
signed with Ed25519 AND ML-DSA-65, envelope v2, [hybrid-signatures.md](../features/hybrid-signatures.md)) and writes it to
`<file>`, which must not exist yet (no overwrite, no symlink following). Error `not_learned` if the site never
finished a crawl.

### `import <file> --catdb <name> [--category <path>]`

Verifies and imports a peer's bundle: signature first, then the publisher must be in `trusted_bundle_keys` (or be
this node). Every page is re-checked against the scope and URL rules. Fetches nothing. Output `imported` (site id,
pages, passages, publisher, next refresh) or `local_is_newer`. Errors: `bad_bundle`, `untrusted_publisher`,
`disabled`.

### `export-dbrt <site> --out <file> [--f32]`

SL-9. Compiles the category the site was learned into as an arena `.dbrt` model file (kind `dbrt-from-catdb-v1`).
`--out` must not exist (files and links are never overwritten; created 0600). `--f32` stores 32-bit weights (half
the size). Prints the report (`sha256`, `bytes`, `vocab`, `leaves`, `depth`, `skipped_non_ascii`). Errors:
`not_found`, `not_learned`, `exists`, `nothing_learned`, `export_too_large`. The file holds the whole category,
including passages taught there by hand or by other sites.

### `mcp [--allow-learn] [--requester <label>] [--catdb <name>]`

SL-2 agent tool: an MCP server on stdio (JSON-RPC 2.0, protocol `2025-06-18`, one message per line, 1 MiB cap).

| Flag | Type | Default | What it does |
|---|---|---|---|
| `--allow-learn` | switch | off | Also list and accept `learn_site` (queues a site). **Gives agents a way to start network reads**: keep it off unless the gateway asks you before each call |
| `--requester` | `[A-Za-z0-9_.@-]{1,64}` | `agent` | Requester label for quotas and provenance; the model cannot change it |
| `--catdb` | catdb name | none | Default target database when a call names none |

Tools: `site_status {url}` (read-only; answers `learned` plus a plain `state`: `not_requested`, `queued`, `learning`,
`learned`, `paused` or `failed`) and `learn_site {url, catdb?, category?}` (only with `--allow-learn`).
Register it in the gateway (format in docs/MCP-GATEWAY.md), for example
`NEXUS_MCP_SERVERS='[{"name":"sitelearn","options":{"type":"stdio","command":"nexus-sitelearn","args":["--dir","<models>/.nexus-catdb","mcp"],"env":{}}}]'`,
and list `learn_site` in `NEXUS_MCP_APPROVAL_TOOLS` and
`NEXUS_ALLOW_WRITE_TOOLS` only if agents should queue sites.

## Security implications

- Nothing here can turn robots.txt off or exceed the config ceilings.
- `insecure_allow_private_hosts` in the config (not a flag) is the only way to reach a private address; it is
  **INSECURE — DEV ONLY**.
- `import` trusts the listed publisher for content; `trusted_bundle_keys` is the control. `export` output contains the
  learned text of public pages (already scrubbed of credential-looking strings) and is safe to share.
- `sitelearn-signing.key` is a private key (0600); `key` prints only the public half.
- `forget --forget-passages` is irreversible for the taught text (by design: secure delete).
- `NEXUS_DOCCONV_BIN` names a program that will be run on downloaded documents: point it only at the `nexus-docconv`
  shipped with NEXUS. It must be an absolute path; documents are parsed only inside that helper's isolated child.

## Examples

Basic:

```sh
nexus-sitelearn --dir models/.nexus-catdb learn https://docs.example.org/guide/ --catdb research --by pheonix
nexus-sitelearn --dir models/.nexus-catdb run
```

Common (repository, weekly refresh, small):

```sh
nexus-sitelearn --dir models/.nexus-catdb learn https://github.com/owner/repo \
  --catdb code --by pheonix --refresh-days 7 --max-pages 100
nexus-sitelearn --dir models/.nexus-catdb status
nexus-sitelearn --dir models/.nexus-catdb pages 1 --limit 10
```

Advanced (background loop, then clean up):

```sh
nexus-sitelearn --dir models/.nexus-catdb run --forever &
nexus-sitelearn --dir models/.nexus-catdb pause 3
nexus-sitelearn --dir models/.nexus-catdb forget 3 --forget-passages
```

Sharing a crawl between two machines:

```sh
# node A
nexus-sitelearn --dir models/.nexus-catdb key          # give this key to node B
nexus-sitelearn --dir models/.nexus-catdb export 1 --out repo.bundle.json
# node B (A's key listed in trusted_bundle_keys)
nexus-sitelearn --dir models/.nexus-catdb import repo.bundle.json --catdb code
nexus-sitelearn --dir models/.nexus-catdb changes 1
```

## Runtime API equivalent

`op: "export_dbrt"` (`site_id`, optional `f32`) writes `<catdb folder>/exports/site-<id>-<time>.dbrt` and returns
`{file, sha256, bytes, kind, vocab, leaves, depth, category, skipped_non_ascii}`; the request cannot choose a path.
Works offline; needs catdb on. Not in the desktop's `sitesOp` allow-list.


`GET /v1/nexus/catdb/sites`, `POST /v1/nexus/catdb/sites/config`, `POST /v1/nexus/catdb/sites/op` with `op` one of
`learn` (`{"learn": {url, requested_by, catdb, ...}}`), `pages`, `set_refresh`, `pause`, `resume`, `forget`, `tick`,
`changes` (`site_id`, `generation`, `limit`), `key`, `export` (`site_id`; answers the bundle), `import` (`bundle`,
`catdb`, `category`; needs catdb on, works offline; 403 `untrusted_publisher`), `suggest` (`text` = the person's own
chat message; answers links, scopes, refusals and known sites; fetches nothing) (all need the management token).
