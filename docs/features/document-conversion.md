# Document conversion: office files, PDFs and e-books to Markdown (`nexus-docconv`)

Plan rows: `NTI-45` (done), `NTI-1` and `NTI-2` (partly done, see section 6), follow-ups `NTI-70`..`NTI-72` in
[`roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Built 2026-12-12.
Command page: [`commands/nexus-docconv.md`](../commands/nexus-docconv.md).

## 1. Overview

Before this change the document index (`UNX-RUN-14`) read only plain text and Markdown. Every Word, PowerPoint,
Excel, OpenDocument, RTF, EPUB and PDF file was refused as `helper-required:<ext>`, so a person could not add a
report or a manual to NEXUS's searchable documents, and the database model could not learn from them.

NEXUS now converts those formats to Markdown with headings, lists and tables kept, using the
[`anydoc`](https://crates.io/crates/anydoc) crate (MIT, pure Rust, by Firecrawl). The conversion never runs inside
the runtime: a small helper program, `nexus-docconv`, parses each document in a locked-down child process.

Formats: DOCX/DOCM, DOC (Word 97-2003), ODT, PPTX/PPTM/PPSX/PPSM, PPT/PPS/POT, XLSX/XLSM/XLSB/XLS, ODS, ODP, RTF,
EPUB 2/3, CSV, and the text layer of PDFs. Scanned (image-only) PDF pages are reported by page number
(`docconv-needs-ocr:pages=...`) and can go to the native OCR path (`nx:ocr`) as page pictures.

## 2. How it works

```mermaid
flowchart LR
  P[person / desktop / crawl] -->|name + base64 document| R[runtime: POST /v1/nexus/documents/ingest]
  R -->|spawn, fixed argv, empty env, no-new-privs, rlimits| H[nexus-docconv --docconv-helper-v1 LABEL]
  R -->|document bytes on stdin| H
  H -->|1 read stdin, capped| H
  H -->|2 seccomp: no open / exec / network| H
  H -->|3 anydoc converts| H
  H -->|one JSON answer on stdout| R
  R -->|Markdown + converter id| I[document index: chunks, search, citations]
```

- `crates/nexus-runtime/src/doc_convert.rs` holds both sides. The **parent side** (`convert_isolated`) is always
  compiled and never parses a document byte. The **helper side** (`run_helper_main`, `convert_in_process`) is
  compiled only with the `docconv` feature, which is the only place `anydoc` is linked.
- `crates/nexus-runtime/src/bin/nexus_docconv.rs` is the helper program. Started by NEXUS it speaks the helper
  protocol; started by a person it reads a file and runs a copy of itself in helper mode, so person-mode
  conversions are isolated too.
- `DocumentIndex::ingest_converted` (in `documents.rs`) stores the converted Markdown under the original name. The
  original bytes stay the identity (SHA-256, dedupe) and the notes record `converted:anydoc-0.2.5`, so documents
  converted by an older converter can be found and converted again.
- `POST /v1/nexus/documents/ingest` takes a new optional `document` field (base64 or a `data:` URL) next to the
  existing `text` and `image` fields. The route finds the helper (`NEXUS_DOCCONV_BIN`, else next to the runtime
  binary), converts in a blocking task, and indexes the result. Without the helper the answer stays
  `helper-required:<ext>:docconv-unavailable`.

Helper protocol (version 1): argv is exactly `--docconv-helper-v1 LABEL`, where `LABEL` is one of the format labels
listed by `nexus-docconv --formats`. stdin is the document; stdout is one JSON object
`{"v":1,"imprisoned":true,"label":"docx","converter":"anydoc-0.2.5","markdown":"..."}` or the same with
`"refused":"<code>"` (and `ocr_pages`/`page_count` for `needs-ocr`). Exit codes: 0 converted, 2 refused, 3 I/O,
64 usage.

## 3. How it is secure

Threat model: a hostile document (zip bomb, deeply nested XML, entity expansion, external entities, malformed
streams that crash or hang a parser, crafted PDF objects) reaches NEXUS from a person, a shared folder or a crawl.
Assets: the runtime process, the person's files and network, the document index.

| Control | Where | Standard |
|---|---|---|
| The parser runs in a separate process, never in the runtime | `convert_isolated` | UNX-SR-07, NIST SC-39, CWE-250 |
| Helper installs a seccomp filter (no `open`/`openat`/`unlink`/`execve`/network) after reading stdin and before parsing; aborts if it cannot | `run_helper_main` → `isolation::self_imprison` | NIST SC-7, SC-39, CWE-250 |
| Imprisonment is observed (a file open must fail) and an answer from a helper that could still open files is refused | `run_helper_main`, `parse_answer` | CWE-693 |
| Parent applies no-new-privs, die-with-parent, 2 GiB address space, 600 s CPU, zero file-size, 64 handles; refuses to spawn where it cannot enforce them | `isolation::pre_exec_hardening`, `require_spawn_hardening` | CWE-400, CWE-636 |
| Input capped at 32 MiB on both sides, Markdown at 16 MiB (refused by name, never cut), answer read capped, wall-clock timeout with kill | `doc_convert.rs` | CWE-400 |
| anydoc's own limits: 128 MiB per zip entry, 512 MiB total inflate, 100,000 entries, XML depth 256, 2 million nodes | anydoc `package::limits` | CWE-409, CWE-776 |
| Fixed argv, allow-listed format label, empty environment, no shell | `convert_isolated` | CWE-78, CWE-88, CWE-214 |
| XML entities: quick-xml never fetches external entities; custom entity chains are not expanded (tested) | anydoc / quick-xml | CWE-611, CWE-776 |
| Macros never run: only text parts are read | anydoc | CWE-94 |
| Control characters (except tab and newline) removed from the Markdown: no terminal escapes, no forged log lines | `strip_controls` | CWE-150, CWE-117 |
| Refusals are fixed codes; converter messages (which can quote document text) and the helper's stderr are discarded | `convert_in_process`, `convert_isolated` | CWE-209 |
| Person CLI writes with `create_new`: never overwrites or follows an existing file or link | `nexus_docconv.rs` | CWE-59, CWE-73 |
| Helper found by absolute env path or next to the executable; PATH is never searched | `locate_helper` | CWE-426, CWE-427 |

Writing code this way does not by itself make NEXUS compliant with any standard; formal compliance needs an
assessment.

## 4. How to use it

Build the helper (it is behind the `docconv` feature so the default build does not change):

```sh
cargo build --release -p nexus-runtime --features docconv --bin nexus-docconv
```

Put `nexus-docconv` next to `nexus-runtime`, or point `NEXUS_DOCCONV_BIN` at it (absolute path).

Convert a file from the command line:

```sh
nexus-docconv report.docx                 # Markdown on stdout
nexus-docconv slides.pptx -o slides.md    # new file; refuses to overwrite
cat sheet.xlsx | nexus-docconv - --format xlsx
nexus-catdb --db notes.catdb teach --category reports --file report.pdf   # NTI-71: converts through this helper
```

Add a document to the runtime's searchable index:

```sh
curl -s http://127.0.0.1:11436/v1/nexus/documents/ingest \
  -H 'Content-Type: application/json' \
  --data "{\"name\":\"report.docx\",\"document\":\"$(base64 -w0 report.docx)\"}"
curl -s 'http://127.0.0.1:11436/v1/nexus/documents/search?q=rainwater%20tank&k=3'
```

The ingest route's body limit is 4 MiB, so documents sent this way can be about 3 MiB; larger files convert with the
CLI and are added as Markdown (`"name":"report.md","text":...`).

## 5. Dependencies

| Name | Version | Purpose | CVE / advisory check |
|---|---|---|---|
| `anydoc` | =0.2.5 (exact pin, feature `docconv` only) | the converter | OSV.dev 2026-12-12: no advisories |
| `pdf-inspector` | 1.27.2 (via anydoc) | PDF text layer to Markdown | OSV.dev 2026-12-12: no advisories |
| `lopdf` | 0.45.0 (via pdf-inspector) | PDF object parser | OSV.dev 2026-12-12: no advisories |
| `ttf-parser` | 0.25.1 (via pdf-inspector) | font tables for text decoding | RUSTSEC-2026-0192: **unmaintained** (no vulnerability); accepted, contained by the sandbox (SECURITY-LOG) |
| `cfb`, `zip`, `quick-xml`, `csv`, `encoding_rs`, `flate2` | as locked | OLE, ZIP, XML, CSV, text encodings | OSV.dev 2026-12-12: no advisories |

The whole workspace lock was checked with `scripts/research/osv_cargo_lock.py` (923 crates). The 18 crates new to the
lock are `anydoc`, `block-padding`, `brotli-decompressor`, `cbc`, `cfb`, `csv`, `csv-core`, `ecb`, `encoding_rs`,
`include_dir`, `include_dir_macros`, `lopdf`, `multiversion_no_op`, `pdf-inspector`, `rangemap`, `ttf-parser`,
`weezl` and `zopfli`. `cbc`/`ecb`/`md-5` are used by lopdf only to read a PDF's own legacy encryption; NEXUS uses
none of them for its own security.

## 6. Limitations and known risks

- **Linux x86_64 only for now.** The helper's seccomp filter exists only there; on Windows and macOS the parent
  refuses (`docconv-unavailable:platform`) instead of running the parser unconfined. `NTI-70` adds the Windows
  AppContainer + Job Object path (the S2 converter's `sandbox_windows.rs`) and ships the helper in the installers;
  it needs a check on the owner's PC.
- **PDF tables.** The PDF text layer converts with full word recall, but on the fixture pdf-inspector merged the
  numbered list after the budget table into the table's last row and added an empty column; MarkItDown kept that
  table correct. `NTI-72` tracks it (report upstream with the fixture, or post-process).
- **Wired into `nexus-catdb teach`, the runtime catdb `teach` op and site learning** since 2026-12-12 (`NTI-71`,
  see [catdb-context.md](catdb-context.md) and [site-learning.md](site-learning.md)); all three run this same helper
  in its isolated child. The desktop file picker for catdb is `NTI-75`.
- **Scanned PDFs** are refused with page numbers; OCR of whole PDFs is `NTI-47`.
- File reads before imprisonment: the helper reads stdin before its filter goes on, as the dream verifier does; it
  opens nothing in that window.
- The fixtures are small and self-written; recall on real-world documents is not yet measured (`NTI-1` gate on a
  larger public corpus stays open with E-NTI-45 in arena-nexus-engine).

## 7. Troubleshooting

| Message | Meaning | Fix |
|---|---|---|
| `helper-required:pdf:docconv-unavailable` | the runtime cannot find the helper | build it (section 4) and put it next to `nexus-runtime`, or set `NEXUS_DOCCONV_BIN` to its absolute path |
| `docconv-unavailable:platform` | not Linux x86_64 | wait for `NTI-70`, or convert on Linux |
| `docconv-needs-ocr:pages=...` | those PDF pages are pictures | send the pages as images (`image` field, `nx:ocr`) |
| `docconv-encrypted` | password-protected document | remove the password in the authoring app first |
| `docconv-resource-limit:<name>` | a safety limit was hit (zip bomb, deep nesting) | the file is refused on purpose; check where it came from |
| `docconv-malformed` / `docconv-missing-part` | the file is damaged or not what its extension says | re-export it from the authoring app |
| `docconv-too-large:...` / `converted-too-large:...` | over 32 MiB in, or over 2 MiB of Markdown for the index | split the document |
| `docconv-timeout` / `docconv-helper-crashed` | the parser hung or crashed (contained) | keep the file and report it; nothing outside the helper was affected |

## 8. Test evidence

- `crates/nexus-runtime/tests/nti45_docconv.rs` (7 tests) and unit tests in `doc_convert.rs` (5) and `documents.rs`
  (`converted_documents_are_stored_with_provenance_and_bounded`).
- Recall gate (self-written ground truth, 11 fixtures): NEXUS minimum 99.25 %, mean 99.93 %, every office/e-book
  table kept 4 × 3; MarkItDown 0.1.10 could not convert ODT, ODS or DOC. PDF table shape: see section 6.
- Hostile files: honest zip bomb refused `resource-limit:max_entry_bytes`, lying-size bomb `malformed`, XML nested
  100,000 deep `resource-limit:max_xml_depth`, billion-laughs and external-entity files produced 8 and 18 bytes
  (nothing expanded or fetched); each under 0.1 s.
- Seeded mutation fuzz: 4,400 mutated documents (400 per fixture), no crash, hang, broken answer or unimprisoned
  helper.
- HistoryTest runs are listed in [`CHANGELOG.md`](../CHANGELOG.md) under the 2026-12-12 NTI-45 entry.
