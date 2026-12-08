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
usage error. Environment variables: none of its own (`HTTPS_PROXY` is used only with `use_system_proxy: true`).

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

## Security implications

- Nothing here can turn robots.txt off or exceed the config ceilings.
- `insecure_allow_private_hosts` in the config (not a flag) is the only way to reach a private address; it is
  **INSECURE — DEV ONLY**.
- `forget --forget-passages` is irreversible for the taught text (by design: secure delete).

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

## Runtime API equivalent

`GET /v1/nexus/catdb/sites`, `POST /v1/nexus/catdb/sites/config`, `POST /v1/nexus/catdb/sites/op` with `op` one of
`learn` (`{"learn": {url, requested_by, catdb, ...}}`), `pages`, `set_refresh`, `pause`, `resume`, `forget`, `tick`
(all need the management token).
