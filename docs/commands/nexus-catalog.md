# `nexus-catalog` — import and search the tool, MCP-server and app catalog

Feature: [tool catalog](../features/tool-catalog.md) (plan rows `NTI-22`, `NTI-61`). Data files:
[`registry/catalog/`](../files/tool-catalog.md). Source: `crates/nexus-detect/src/bin/nexus-catalog.rs`, library
`nexus_detect::catalog`.

## Synopsis

```text
nexus-catalog import-selfhosted <awesome-selfhosted-data dir> --commit <sha> [--out <file>]
nexus-catalog import-markdown <list.md> --list <owner/name> --list-licence <SPDX> --commit <sha> --path <file in repo>
                              --kind <mcp-server|list|tool> [--licences <cache dir>] [--out <file>]
nexus-catalog search <list|catalog.jsonl> <words...> [--kind <k>] [--allow <SPDX,SPDX>] [--limit <n>] [--cache <dir>]
nexus-catalog stats <list|catalog.jsonl> [--cache <dir>]
nexus-catalog lists [--cache <dir>]
nexus-catalog update <list> --from <catalog.jsonl> --as-of <YYYY-MM-DD> [--cache <dir>]
lists: mcp-servers, selfhosted-apps, awesome-lists
```

**Privileges:** none; run as a normal user. The command never uses the network and never runs anything it reads: a
catalog entry has no install command.

## Subcommands and flags

| Subcommand | Flag | Type | Default | Meaning |
|---|---|---|---|---|
| `import-selfhosted` | `<dir>` | path | required | A local checkout of `awesome-selfhosted/awesome-selfhosted-data` (reads `software/*.yml` with a small YAML subset reader, no YAML library, no tags or anchors) |
| | `--commit` | hex, 7..64 chars | required | Commit of that checkout; copied into every entry's `source.commit` (anything else is a usage error, exit 2) |
| | `--out` | path | stdout | Where to write the JSON lines |
| `import-markdown` | `<list.md>` | path | required | An awesome-style Markdown list (`- [name](https://github.com/o/r) - description`) |
| | `--list` | `owner/name` | required | The list's repository, recorded in `source.list` |
| | `--list-licence` | SPDX id | required | The list's own licence. **Gate:** NoDerivatives and NonCommercial licences (for example `CC-BY-NC-ND-4.0`) are refused with exit 1, because the catalog is a derived work |
| | `--commit` | hex | required | Commit of the list |
| | `--path` | path in repo | required | The list file's path inside its repository (for `source.path`) |
| | `--kind` | `mcp-server`, `list`, `tool` | required | Kind given to every entry |
| | `--licences` | dir | none | Licence-text cache written by `scripts/research/nti22_fetch_licences.py`; without it every entry is `NOASSERTION` |
| | `--out` | path | stdout | Output file |
| `search` | `<list\|catalog.jsonl> <words...>` | list name or path, words | required | Ranks entries by word hits in name, tags and description |
| | `--kind` | string | any | Keep one kind only |
| | `--allow` | comma list of SPDX ids | any | Keep only entries whose licence is in the list (the accepted-licence selector) |
| | `--limit` | 1..1000 | 10 | Maximum results (values above 1000 are lowered to 1000) |
| `stats` | `<list\|catalog.jsonl>` | list name or path | required | Prints the day of the data, whether it is an updated copy, entry count, missing licence/source count and licence totals as JSON |

| `lists` | none | | | Prints each shipped list with its number of entries and the day it was taken |
| `update` | `<list>` | list name | required | Which shipped list to replace by a newer copy |
| | `--from` | path | required | A catalog file written by one of the import commands. Every line is checked first |
| | `--as-of` | `YYYY-MM-DD` | required | The day the outside list was taken. Must be a past day and newer than the copy in use |
| all four | `--cache` | folder | `.nexus/catalog` in your home folder | Where updated copies are kept |

`HOME` (`USERPROFILE` on Windows) is read to find the default cache folder; no other variable is.

### How old is the data?

The three shipped lists are compiled into the program (row OMS-E9), so `search mcp-servers postgres` works in any
folder and without a network. Before its results, `search` prints the day of the data on the error stream, for example
`mcp-servers as of 2026-12-12 (built in)`. `update` is the only way to change it, reads a local file and never fetches
one. An updated copy whose checksum or date is wrong is not used: the built-in list is, with a warning. For your own
file the program says that the day is not known.

**Exit codes:** 0 ok; 1 refused list licence or bad input file (size cap, bad JSON, unreadable); 2 usage error.

**Output:** JSON lines, one `CatalogEntry` per line (fields in [the files page](../files/tool-catalog.md#entry-format));
`stats` prints one JSON object; `search` prints matching entries as JSON lines.

## Security

- Input files are untrusted: sizes are capped, text fields have control and bidi characters removed (CWE-150,
  Trojan-Source), commit ids must be hex, errors carry no paths (CWE-209).
- Licence detection is offline, by fingerprints of licence-file text plus `SPDX-License-Identifier` lines; mixed or
  unknown texts are flagged `licence_review: true` instead of guessed.
- The licence-text fetcher (`scripts/research/nti22_fetch_licences.py`, research helper) only contacts
  `raw.githubusercontent.com`, validates owner/repo names with an allow-list, re-checks the final host after
  redirects, caps bodies at 64 KiB and keeps TLS verification on.

## Examples

```bash
# Basic: find MCP servers for Postgres under permissive licences.
cargo run -q -p nexus-detect --bin nexus-catalog -- search registry/catalog/mcp-servers.jsonl postgres --allow MIT,Apache-2.0 --limit 5

# Common: licence totals of the shipped self-hosted catalog.
cargo run -q -p nexus-detect --bin nexus-catalog -- stats registry/catalog/selfhosted-apps.jsonl

# Advanced: a ND-licensed list is refused (exit 1).
nexus-catalog import-markdown README.md --list hesreallyhim/awesome-claude-code --list-licence CC-BY-NC-ND-4.0 \
  --commit 3b0e42c6b98fe51a1e8b5de10c5731b761d8b623 --path README.md --kind tool
```

## Refresh the shipped catalog

1. Shallow-clone the three lists at the commit you want, each into its own empty folder:
   `awesome-selfhosted/awesome-selfhosted-data`, `punkpeye/awesome-mcp-servers`, `sindresorhus/awesome`.
2. Fetch licence texts: `python3 -I scripts/research/nti22_fetch_licences.py --list awesome-mcp-servers/README.md --cache lic-cache`
   (and the same for `awesome/readme.md`).
3. Import:

```bash
B=target/debug/nexus-catalog
$B import-selfhosted awesome-selfhosted-data --commit <sha> --out registry/catalog/selfhosted-apps.jsonl
$B import-markdown awesome-mcp-servers/README.md --list punkpeye/awesome-mcp-servers --list-licence MIT \
   --commit <sha> --path README.md --kind mcp-server --licences lic-cache --out registry/catalog/mcp-servers.jsonl
$B import-markdown awesome/readme.md --list sindresorhus/awesome --list-licence CC0-1.0 \
   --commit <sha> --path readme.md --kind list --licences lic-cache --out registry/catalog/awesome-lists.jsonl
```

4. Run `stats` on each file (gate: `missing_licence_or_source` must be 0), update the commits, entry counts and
   SHA-256 values in `registry/catalog/manifest.json`, and archive the run with `scripts/history_test.py`.

## Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `list licence ... does not allow a derived catalog` | The list is NoDerivatives/NonCommercial | Link the list instead of importing it |
| The usage text, exit 2 | A flag is missing, or `--commit` got a branch name instead of a hex commit id | Pass every required flag and the commit id |
| `input too large` | A list or catalog file is above the size cap | Check that the right file was passed |
| Many `NOASSERTION` entries | `--licences` missing or the cache is empty | Run the fetcher first |
