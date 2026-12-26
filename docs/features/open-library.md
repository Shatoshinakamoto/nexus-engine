# Open library: search, download and learn public books, papers and datasets

Security summary: off by default (NIST AC-3, CM-7); HTTPS only to each source's listed hosts with public addresses
only (CWE-918); per-source pacing, robots.txt for files, byte caps and timeouts (CWE-400, CWE-770); licences decided
per item and failing closed; downloads start from the source's own record, never from a caller's item (CWE-345);
content-addressed files with checksum checks (NIST SI-7); a ledger of every action and refusal (NIST AU-2);
public SQL only to published servers, in a read-only session behind a statement gate (CWE-89).

Plan and task ids: [OPEN-LIBRARY-PLAN](../roadmap/OPEN-LIBRARY-PLAN.md) (`KNOW-13`..`KNOW-27`). Command:
[`nexus-library`](../commands/nexus-library.md). Terms record: [open-library-terms](../files/open-library-terms.md).
Runtime settings: [`library.json`](../configuration/library-json.md).

## 1. Overview

The open library finds items in public sources, tells you for each one what its licence allows (download, keep,
pass on, teach or train), downloads the ones you pick, and teaches their text into a category database (catdb) so
chats can use it. A rule can do the same on its own: "find up to 5 items about reservoirs on Zenodo and Europe PMC
that I may train on, download them and teach them into `notes`".

Sources (2026-12-26): Internet Archive, arXiv, Hugging Face datasets, Zenodo, GitHub repositories, Europe PMC open
access articles, Project Gutenberg (offline catalogue), and the public MySQL servers of Ensembl and UCSC. OpenAlex is
listed but needs an API key, which NEXUS does not store yet (`KNOW-24`).

The older Open-knowledge card (`KNOW-01..12`) stays: it is a bundled catalogue of collections and makes a JSONL list.
It fetches nothing; its wording says so since 2026-12-26.

## 2. How it works

```mermaid
sequenceDiagram
  participant P as Person (desktop or CLI)
  participant R as Runtime library routes
  participant L as nexus-library
  participant S as Source API
  participant D as catdb
  P->>R: search zenodo "assembly language"
  R->>L: search (after switch and offline checks)
  L->>S: one paced HTTPS call (documented API)
  S-->>L: answer (untrusted)
  L-->>P: items with licence and what it allows
  P->>R: get zenodo 7081411
  R->>L: lookup the source's own record, then download
  L->>S: file fetch (robots.txt, size cap, checksum)
  L-->>P: stored file, sha256, checksum verified
  P->>R: learn into catdb "notes", category papers/cs
  R->>L: licence checked again, text extracted
  L->>D: teach passages labelled with link, file and licence
```

- **Crate** `crates/nexus-library`: `terms.rs` (record parser), `licence.rs` (normaliser and use decisions),
  `connectors/` (one parser per source, tested on recorded answers in `tests/fixtures/`), `client.rs` (pacing,
  robots.txt, fetch through `nexus-sitelearn`, `search`, `lookup`, `download`), `store.rs` (files and records),
  `learn.rs`, `auto.rs`, `public_sql.rs` + `sql_gate.rs` (feature `public-sql`), `bin/nexus_library.rs`.
- **Runtime** `crates/nexus-runtime/src/library_routes.rs`: `/v1/nexus/library/{config,sources,items,op}`. Files
  live in `<models>/.nexus-library/`.
- **Desktop** `claude-ui/src/components/LibraryPanel.tsx` in Model Workshop, knowledge step, above the catalogue card.

What a licence allows (crate `licence.rs`, `decide`):

| Licence kind | download / keep | pass on | teach / train |
|---|---|---|---|
| Public domain, CC0, US government work, PG US public domain | yes | yes | yes |
| CC BY, MIT, Apache-2.0, BSD, ISC, MPL, ODC-By, CDLA-Permissive | yes | yes (with credit) | yes (with credit) |
| CC BY-SA, GPL, LGPL, AGPL, GFDL, ODbL | yes | only after "I accept share-alike duties" | only after that switch |
| Any NC (non-commercial) | yes | yes for NC use | only after "my use is non-commercial" |
| Any ND (no derivatives) | yes | yes | never |
| arXiv default licence | yes (research) | no | no |
| Unknown, `verify-per-file` | no (the source page only) | no | no |
| Gated, private, restricted, embargoed, not open access | no | no | no |

## 3. How it is secure

Threats: a hostile or broken source answer (huge, malformed, links to private addresses), a caller trying to download
something its licence forbids, a library used to hammer a source, a crafted SQL statement, a terminal escape in a
title, a stored file swapped on disk.

| Control | Where | Standard |
|---|---|---|
| Off until `library.json` `enabled: true`; offline mode refuses every network operation | `library_routes.rs` | NIST AC-3, CM-7, SC-7 |
| Management token and local origin for every route | `server.rs` prefixes | CWE-306, NIST AC-3 |
| Turning it on is a sensitive desktop action (native confirmation + audit) | `methods.rs`, `describe.rs`, `types.ts` | NIST AU-2 |
| HTTPS only, no credentials in links, host must be one of the source's listed hosts, public IP addresses only (pinned), redirects only within the hosts | `text::https_on_hosts`, `nexus-sitelearn` fetch | CWE-918 |
| Per-source minimum gap and per-minute window; robots.txt with crawl delay for files | `client.rs` | CWE-770, source terms |
| Byte caps (API answers 8 MiB, files 32 MiB, Gutenberg catalogue 128 MiB unpacked), timeouts, result and file count caps, bounded strings | `client.rs`, connectors | CWE-400 |
| Content-type allow-lists per purpose | `fetch.rs` `api_type`, `data_type` | CWE-434 |
| Licence decided per item, failing closed; checked again before teaching under the current switches | `licence.rs`, `learn.rs` | OWASP ASVS V1 (business logic) |
| Downloads start from the source's own record; route bodies refuse unknown fields | `Library::lookup`, `OpRequest` `deny_unknown_fields` | CWE-345, CWE-20 |
| Files stored by SHA-256, re-hashed when read, published checksums verified | `store.rs`, `client.rs` | NIST SI-7 |
| Owner-only folders and files (0700/0600), atomic writes | `store.rs`, `library_routes.rs` | NIST AC-3 |
| Titles and summaries cleaned of control characters and tags; shown as plain React text | `text.rs`, `LibraryPanel.tsx` | CWE-150, CWE-79 |
| Public SQL: listed servers only, read-only session and transaction, statement gate (one statement, no comments, SELECT/WITH/SHOW/DESCRIBE/EXPLAIN only, deny-list), database name pattern, row cap, statement timeout, pacing | `public_sql.rs`, `sql_gate.rs` | CWE-89, NIST AC-6 |
| Ledger of searches, downloads, refusals and lessons | `store.rs` `log` | NIST AU-2, AU-3 |

SECURITY-WARNING: the public MySQL servers of Ensembl and UCSC speak plain MySQL without TLS. Only public data is
read and no secret is sent (the published user names have no password), but answers could be read or changed on the
way. Accepted risk, recorded in the security log.

Formal compliance with any of these standards needs an assessment; this page lists controls only.

## 4. How to use it

Desktop: Model Workshop, step "Knowledge", card "Library". Turn "Library on" (the desktop asks you to confirm), pick a
source, type words, Search. Each result shows its licence and what it allows. Download takes the files; Teach puts
their text into a category database you name (create it first in the Category database step, and turn catdb on).
"Find and train" runs one rule: pick sources, words, how many items; "Show the plan" downloads nothing.

Command line:

```sh
nexus-library sources
nexus-library search zenodo assembly language --per-page 5
nexus-library get zenodo 7081411
nexus-library learn europe-pmc PMC13888820 --catdb ~/notes.catdb --category papers/biology
nexus-library auto rule.json --dry-run
nexus-library auto rule.json --catdb ~/notes.catdb --category auto/assembly
nexus-library sql --service ensembl-mysql --database "" --query "SHOW DATABASES LIKE 'homo_sapiens_core%'"
```

A rule file:

```json
{"name":"assembly-notes","query":"assembly language","sources":["europe-pmc","github-repos"],
 "need":"train","licences":[],"formats":["xml","md"],"max_items":3,"max_bytes":5000000,"per_source":5}
```

Behind a TLS-inspecting proxy (cloud sandboxes) add `--system-proxy --ca-file <bundle>`.

## 5. Dependencies

No new third-party crate: every dependency was already in `Cargo.lock`. OSV.dev was asked on 2026-12-26 for each
pinned version and listed no advisory.

| Crate | Version | Why |
|---|---|---|
| nexus-sitelearn | workspace | SSRF-guarded fetcher, robots.txt, resolver |
| nexus-catdb | workspace | Teaching target |
| url | 2.5.9 | Link parsing for the host check |
| sha2, sha1, md-5, hex | 0.10.9, 0.10.7, 0.11.0, workspace | File hashes and published checksums (SHA-1 and MD5 only to compare with what a source publishes, never for security decisions) |
| flate2 (rust_backend) | 1.1.11 | Gutenberg catalogue gunzip |
| mysql (rustls-tls, optional `public-sql`) | 28.0.4 | Public SQL in the CLI only |
| serde, serde_json, tokio, clap | workspace | Parsing, runtime, CLI |

## 6. Limitations and known risks

- A licence shown is what the source's record says on the day; a source can be wrong. Check before commercial use.
- arXiv papers keep the default licence until per-paper licences are read (`KNOW-15b`), so none can be taught yet.
- GitHub items offer the README only; whole repositories go through code learning (`KNOW-26`).
- Hugging Face items list top-level files only; very large datasets exceed the 32 MiB file cap.
- Gutenberg items list files only when you set a mirror template (`gutenberg_mirror`).
- PDF and EPUB need the document converter (`nexus-docconv`, Linux only for now); without it they are skipped.
- The pacing state lives in memory: two processes (CLI and runtime) pace separately.
- Public SQL is plain text on the way (see the warning above) and CLI-only (`KNOW-20b`).

## 7. Troubleshooting

| Code | Meaning | What to do |
|---|---|---|
| `disabled` (409) | The library switch is off | Turn "Library on" or set `enabled` in `library.json` |
| `offline_mode` (409) | Offline mode is on | Turn offline mode off for searches and downloads |
| `rate_limited` (429) | The source answered 429 (shared cloud addresses run out quickly on Hugging Face) | Wait a few minutes |
| `licence_forbids_download` / `licence_forbids_training` (403) | The licence does not allow it | Pick another item, or a switch if your use fits |
| `robots_disallow` (403) | The file's host disallows it | Nothing; NEXUS will not fetch it |
| `key_needed` | The source needs an API key | Not supported yet (`KNOW-24`) |
| `nothing_to_teach` | No file had readable text | Install the document converter for PDF/EPUB |
| `bad_id` / `not_found` | The id does not fit the source or does not exist | Copy the id from a search result |
| `sql_backend` | The server could not be reached | Port 3306/5306 may be blocked on your network |

Test evidence (all 2026-12-26, cloud):

- Live runs against the real sources: [`2026-12-26_134730Z_library_5d869ac`](../../HistoryTest/runs/2026-12-26_134730Z_library_5d869ac/RUN.md)
  (found "download all" stopping at Europe PMC's 403; see its note) and
  [`2026-12-26_135325Z_library_6ebe811`](../../HistoryTest/runs/2026-12-26_135325Z_library_6ebe811/RUN.md) after the fix: seven
  searches, Europe PMC XML downloaded with HTML and PDF skipped, 16 passages taught, GPL README refused then taught
  with the share-alike switch, forget, public SQL refused by the network (KNOW-PC-1).
- Check runs (format, tests, clippy, desktop, docs): [`2026-12-26_133626Z_library_585c105`](../../HistoryTest/runs/2026-12-26_133626Z_library_585c105/RUN.md)
  (fail: parity order, see note), [`2026-12-26_135430Z_library_1e3b6c9`](../../HistoryTest/runs/2026-12-26_135430Z_library_1e3b6c9/RUN.md)
  (fail: unlinked docs, see note), [`2026-12-26_140251Z_library_acc22e0`](../../HistoryTest/runs/2026-12-26_140251Z_library_acc22e0/RUN.md)
  (pass) and [`2026-12-26_142029Z_library_4cf5b44`](../../HistoryTest/runs/2026-12-26_142029Z_library_4cf5b44/RUN.md) (pass, after the
  open-knowledge fixes).
