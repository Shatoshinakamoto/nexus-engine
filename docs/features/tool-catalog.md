# Tool, MCP-server and app catalog with licences (`NTI-22`, `NTI-61`)

Status: built 2026-12-12 (catalog data + importer + search; no desktop panel yet). Plan rows `NTI-22`, `NTI-61` in
[NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).

## 1. Overview

NEXUS needs a searchable list of tools people can attach (MCP servers, self-hosted apps, other curated lists), and
each one must say **what licence it is under and where the entry came from**, so a person (and the licence pools of
`LIC`) can tell an MIT server from an AGPL or "all rights reserved" one before using it. `NTI-22` imports curated
lists into such a catalog; `NTI-61` reads awesome-selfhosted from its YAML data source (licence and platform fields)
instead of the rendered page.

The catalog ships as data in [`registry/catalog/`](../files/tool-catalog.md): 1,363 self-hosted apps, 5,066 MCP
servers and 676 curated lists, every entry with a licence (an SPDX id, or `NOASSERTION` plus the reason) and a source
(list, list commit, file, line). Nothing in it is ever installed or run by NEXUS: an entry has no command field.

## 2. How it works

```mermaid
flowchart LR
  Y[awesome-selfhosted-data\nsoftware/*.yml] -->|YAML subset reader| I[nexus-catalog import-selfhosted]
  M[awesome-style Markdown list] --> J[nexus-catalog import-markdown]
  F[scripts/research/nti22_fetch_licences.py\nraw licence files, cache] --> J
  I --> G{list licence gate}
  J --> G
  G -->|ND / NC list| X[refused: link only]
  G --> E[(catalog JSON lines\nlicence + source per entry)]
  E --> S[nexus-catalog search\nwords, kind, allowed licences]
```

- `crates/nexus-detect/src/catalog.rs`: parsers, licence detection from licence-file text (22 families plus
  `SPDX-License-Identifier:` lines; GNU texts anchored on their dated title line), the list-licence gate, search.
- `crates/nexus-detect/src/bin/nexus-catalog.rs`: `import-selfhosted`, `import-markdown`, `search`, `stats`
  ([command page](../commands/nexus-catalog.md)).
- `scripts/research/nti22_fetch_licences.py`: one-off fetch of each listed GitHub repository's licence file into a
  local cache (fixed host `raw.githubusercontent.com`, size and time caps). Runs only when the catalog is refreshed.

Licence evidence labels: `list-data` (the list's own field), `licence-file` (text recognised), `spdx-line`,
`no-licence-file` (no licence file found: all rights reserved by default), `unrecognised-text` (custom or
proprietary text), `several-licences` (dual or mixed text: fail closed), `not-fetched`, `not-github`.
`licence_review: true` marks every entry whose licence is not a recognised free licence or is unknown.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Malicious install command in a list entry | entries have no command field; nothing is run | CWE-78, plan §11 |
| Licence misread as permissive | fail closed: only one recognised family gives an id; none/several = `NOASSERTION` + reason | CWE-20, NIST CM-10 |
| Importing a list whose licence forbids derived works | list-licence gate refuses ND/NC lists (`hesreallyhim/awesome-claude-code` is CC-BY-NC-ND-4.0: refused) | NIST CM-10 |
| Share-alike / attribution duties | CC-BY-SA list data keeps its licence and an attribution line per entry; MIT list notice shipped beside the data | CC-BY-SA-3.0, MIT |
| Hostile text (bidi, control characters, huge lines) | `clean()` strips control and bidi characters, caps lengths; badges dropped | CWE-116, CWE-400 |
| YAML deserialisation attacks | line-based subset reader: no anchors, aliases, tags or object construction | CWE-502 |
| SSRF / path traversal in the fetcher | fixed host only, final URL re-checked, owner/repo allow-list before use in URLs and file names | CWE-918, CWE-22 |
| An old or changed copy replaces the catalog | every copy has a day and a checksum; `update` refuses an older one; the day is always shown | CWE-1328, CWE-354 |
| Catalog tampering | `registry/catalog/manifest.json` pins SHA-256 of each file and the list commits | NIST SI-7 |

## 4. How to use it

```bash
# Search MCP servers for postgres, only MIT or Apache-2.0 licensed.
cargo run -q -p nexus-detect --bin nexus-catalog -- search registry/catalog/mcp-servers.jsonl postgres --allow MIT,Apache-2.0 --limit 5
# Licence and evidence counts of a catalog file.
cargo run -q -p nexus-detect --bin nexus-catalog -- stats registry/catalog/selfhosted-apps.jsonl
```

Refresh (maintainers): clone the lists at a chosen commit, run the fetcher for Markdown lists, then the importer; the
exact commands are in the [command page](../commands/nexus-catalog.md#refresh-the-shipped-catalog). Update
`manifest.json` and [`docs/files/tool-catalog.md`](../files/tool-catalog.md) in the same change.

## 5. Dependencies

No new crate: `serde`, `serde_json`, `thiserror` (workspace-pinned). The fetcher uses the Python standard library.
Lists read (2026-12-12): awesome-selfhosted-data `6b8f3f3` (CC-BY-SA-3.0), punkpeye/awesome-mcp-servers `d0271aa`
(MIT), sindresorhus/awesome `bc98e51` (CC0-1.0). Not imported: hesreallyhim/awesome-claude-code (CC-BY-NC-ND-4.0),
glama.ai registry (API needs a key and per-record attribution; link only).

## 6. Limitations and known risks

- Licence-file detection reads the default branch's top-level licence file only; a repository whose code is under a
  different licence than its LICENSE file, or that changes licence later, is not tracked until the next refresh.
- 389 of 5,066 MCP entries stay `NOASSERTION` (330 without any licence file, 36 custom texts, 7 mixed, 16 not
  fetched); 275 of 676 curated lists too. They are flagged `licence_review`.
- awesome-selfhosted's `⊘ Proprietary` becomes `LicenseRef-Proprietary`.
- Descriptions are the lists' own words (marketing claims are not verified).
- No desktop panel yet; the catalog is read by the CLI and is ready for the connector browser.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `list licence ... does not allow a derived catalog` | the list is ND/NC: link to it instead of importing |
| many `not-fetched` | the fetcher was not run, or GitHub rate-limited it: run it again (cached results are kept) |
| `bad catalog line` in search | the file was edited by hand; regenerate it with the importer |

## 8. Test evidence

- Unit tests: `cargo test -p nexus-detect --lib catalog` (licence texts incl. the GPL/MPL cross-mention bug found by
  the first full import, list-licence gate, YAML subset, Markdown entries, bidi cleaning, search filters).
- Full import and spot check: HistoryTest area `catalog-nti22` (see `HistoryTest/INDEX.csv`): 7,105 entries, 0
  without licence or source; 30 random `licence-file` MCP entries checked by hand against their text, 30/30 right.
