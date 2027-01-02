# `registry/catalog/` — shipped tool, MCP-server and app catalog data

Feature: [tool catalog](../features/tool-catalog.md). Written by [`nexus-catalog`](../commands/nexus-catalog.md);
read by `nexus-catalog search`/`stats` and by anything that loads `nexus_detect::catalog` entries. Added 2026-12-12
by the "Run tool, router and client studies" thread for plan rows `NTI-22` and `NTI-61` (owner's tool list).

## Files

| File | What it is | Source list (licence) | Entries |
|---|---|---|---|
| `selfhosted-apps.jsonl` | Self-hosted apps with their licence and platform fields | `awesome-selfhosted/awesome-selfhosted-data` @ `6b8f3f30` (CC-BY-SA-3.0: attribution kept in every entry) | 1,363 |
| `mcp-servers.jsonl` | MCP servers; licence read from each project's licence file | `punkpeye/awesome-mcp-servers` @ `d0271aac` (MIT) | 5,066 |
| `awesome-lists.jsonl` | Other curated lists (pointers, kind `list`) | `sindresorhus/awesome` @ `bc98e517` (CC0-1.0) | 676 |
| `LICENSE-awesome-mcp-servers.txt` | The MIT notice of the MCP list, kept because the catalog is derived from it | — | — |
| `manifest.json` | Schema version, list commits, list licences, SHA-256 and entry count of every data file, and the lists refused on purpose | — | — |

Refused on purpose (recorded in `manifest.json`): `hesreallyhim/awesome-claude-code` (CC-BY-NC-ND-4.0, no derived
works) and the glama.ai registry (API key and per-record attribution required). Both are linked, not imported.

## Dates and updated copies

`manifest.json` has the day the lists were taken (`generated`). The program compiles the lists and this day in. An
updated copy lives in the cache folder (default `.nexus/catalog` in the home folder), written only by
[`nexus-catalog update`](../commands/nexus-catalog.md): `<list>.jsonl` and a `manifest.json` with
`{"lists": {"<list>": {"as_of": "YYYY-MM-DD", "sha256": "..."}}}`. A copy is used only when it is newer than the built-in
list, its day is a real past day and its SHA-256 matches (CWE-354, NIST SI-7). Delete the folder to go back.

## Entry format

One JSON object per line:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | `<kind>:<owner>/<repo>` or `<kind>:<slug>`; unique within a file |
| `kind` | `self-hosted-app`, `mcp-server`, `list`, `tool` | What the entry is |
| `name`, `url`, `description` | string | Cleaned text (control and bidi characters removed, length-capped) |
| `source_code_url` | string or absent | Source repository |
| `licence` | SPDX id, `LicenseRef-Proprietary` or `NOASSERTION` | Detected licence |
| `licence_evidence` | `list-data`, `licence-file`, `spdx-line`, `no-licence-file`, `unrecognised-text`, `several-licences`, `not-fetched`, `not-github` | Where the licence came from (shipped counts: 5,120 / 1,363 / 10 / 515 / 61 / 8 / 26 / 2) |
| `licence_review` | bool | `true` when detection was unsure (several licences, unknown text): a person should look |
| `tags`, `platforms` | string arrays | Category heading, list tags, languages/platforms |
| `source` | object | `list`, `list_licence`, `commit`, `path`, `line`: exactly where the entry came from |
| `attribution` | string or absent | Attribution line required by the list's licence (CC-BY-SA) |

## Changing these files

Never edit entries by hand: regenerate with the [refresh steps](../commands/nexus-catalog.md#refresh-the-shipped-catalog),
update `manifest.json` in the same change, and archive the import run in `HistoryTest/`. A new list needs the
project owner's yes and its licence must pass the list-licence gate.

## Risks of getting it wrong

- A wrong licence could lead someone to use a project outside its terms: entries flagged `licence_review` or
  `NOASSERTION` must not be treated as permissive; the `--allow` filter only keeps exact SPDX matches.
- The catalog is a list of third-party projects, not a vetted allow-list: nothing in it is installed or trusted
  automatically, and descriptions are the lists' own words.

## Evidence

[`HistoryTest/runs/2026-12-12_215939Z_catalog-nti22_186ebd1`](../../HistoryTest/runs/2026-12-12_215939Z_catalog-nti22_186ebd1/RUN.md)
(gate: 7,105 entries, 0 missing licence or source; fresh import byte-identical; ND list refused; 30/30 spot checks;
a later note records the heading-tag fix and the regenerated MCP file).
