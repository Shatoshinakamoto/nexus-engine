# Open-knowledge catalogue (`KNOW-01`..`KNOW-12`)

## 1. Overview

A bundled list of 35 public collections (book lists, open textbooks, papers, dataset corpora, public database
servers) that NEXUS Desktop shows in Model Workshop, knowledge step, card "Open knowledge". Each entry carries its
licence and what that licence covers. The card searches the list, checks each picked entry against the licence rule
and makes a JSONL list of what may be used. **It downloads nothing and runs no query.** Live search, downloads and
teaching are the [open library](open-library.md) (`KNOW-13`..`KNOW-27`), shown in the card above it.

## 2. How it works

- Catalogue: `registry/open-knowledge-sources-v1.json`, compiled into the runtime (`open_knowledge.rs`) and copied
  into the desktop (`claude-ui/src/lib/openKnowledge.ts`, a test checks both match).
- Fields that say what a licence covers: `licence_scope` (`list` for link lists such as Free Programming Books,
  `content` otherwise), `content_licence` (`verify-per-file` where the linked items differ), `tool_licence` (the
  licence of a corpus's code, never shown as the content's), `licence_recorded` (date the licence file was read).
- Licence rule (`check_license`, the same in Rust and TypeScript): no-derivatives entries are never used for
  training; a link list never passes the training rule on its own licence (`list_licence_only`); unchecked
  licences are refused (`license_unverified`); non-commercial entries need the non-commercial switch.
- Importers turn Free Programming Books Markdown/JSON, HTML link pages, Internet Archive search JSON, Codeberg
  repository JSON and dataset manifests (JSONL, CSV) into entries; every imported entry is `verify-per-file` unless
  its own record says otherwise. A file over the limits (10,000 entries, 50,000 manifest rows, 1 MiB per row) is
  refused as a whole with an error that names the limit; nothing is cut short silently.
- Runtime routes (management prefix): `GET /v1/nexus/open-knowledge/sources`, `POST .../search` (search and plan
  preview), `POST .../sql-check` (says whether a query is read-only; runs nothing).

## 3. How it is secure

| Control | Where | Reference |
|---|---|---|
| Fail-closed licence rule; lists and corpora never claim their code or list licence for their content | `check_license`, `checkKnowledgeLicense` | CWE-1059, NIST SA-4 |
| Importers bounded and refuse over-limit files instead of truncating | `MAX_*` constants, `CatalogError` | CWE-400, CWE-770 |
| HTTPS-only links, ids and categories cleaned | importers, `is_safe_https_url` | CWE-20, CWE-918 |
| Read-only SQL check shared with the library's gate (one statement, read-only first word, no comments, no word that writes, locks, sleeps, reads files or runs the query, such as `ANALYZE`) | `validate_readonly_sql_query` -> `nexus_library::sql_gate::check`; desktop preview `checkReadonlySql` | CWE-89, CWE-400 |
| Routes behind the management prefix; `deny_unknown_fields`; no network egress | `open_knowledge_routes.rs`, `server.rs` | CWE-306, CWE-20 |

## 4. How to use it

Model Workshop, knowledge step, card "Open knowledge": type words, pick entries, choose what the list is for, then
"Make a list of N source(s)". Copy the JSONL list. To actually fetch and teach, use the Library card above it.

## 5. Dependencies

No third-party crate of its own (serde, serde_json, axum from the runtime). The SQL check uses the in-tree
`nexus-library` crate.

## 6. Limitations and known risks

Licences are recorded by hand; most entries say `verify-per-file` because the linked items differ. A recorded
licence can go out of date: check the date in `licence_recorded`.

## 7. Troubleshooting

`list_licence_only`: a link list cannot be used for training by itself; open the Library card to find the linked
items with their own licences. `license_unverified`: the licence is not recorded; pick another entry or check it
yourself. `catalog exceeds the limit`: split the manifest.

Test evidence: [`2026-12-26_142029Z_library_4cf5b44`](../../HistoryTest/runs/2026-12-26_142029Z_library_4cf5b44/RUN.md) (pass: 14 runtime
open-knowledge and library tests, 737 desktop tests incl. the SQL preview and list-licence tests).
