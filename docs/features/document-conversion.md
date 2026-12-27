# Document conversion: office files, PDFs, e-books, web pages and JSON to Markdown (`nexus-docconv`)

Plan rows: `NTI-45` (done), `NTI-1` (done 2026-12-12: HTML and JSON natively, section 9), `NTI-2` (partly done, see
section 6), follow-ups `NTI-70`..`NTI-72` in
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

HTML (`.html`, `.htm`, `.xhtml`) and JSON (`.json`) are converted by NEXUS's own small converter in the runtime
itself, on every platform and without the helper (section 9).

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
  original bytes stay the identity (SHA-256, dedupe) and the notes record `converted:anydoc-0.2.5-nexus-1` (`anydoc-0.2.5` before NTI-72), so documents
  converted by an older converter can be found and converted again.
- `POST /v1/nexus/documents/ingest` takes a new optional `document` field (base64 or a `data:` URL) next to the
  existing `text` and `image` fields. The route finds the helper (`NEXUS_DOCCONV_BIN`, else next to the runtime
  binary), converts in a blocking task, and indexes the result. Without the helper the answer stays
  `helper-required:<ext>:docconv-unavailable`.

Helper protocol (version 1): argv is exactly `--docconv-helper-v1 LABEL`, where `LABEL` is one of the format labels
listed by `nexus-docconv --formats`. stdin is the document; stdout is one JSON object
`{"v":1,"imprisoned":true,"label":"docx","converter":"anydoc-0.2.5-nexus-1","markdown":"..."}` or the same with
`"refused":"<code>"` (and `ocr_pages`/`page_count` for `needs-ocr`). Exit codes: 0 converted, 2 refused, 3 I/O,
64 usage.

## 3. How it is secure

Threat model: a hostile document (zip bomb, deeply nested XML, entity expansion, external entities, malformed
streams that crash or hang a parser, crafted PDF objects) reaches NEXUS from a person, a shared folder or a crawl.
Assets: the runtime process, the person's files and network, the document index.

| Control | Where | Standard |
|---|---|---|
| The parser runs in a separate process, never in the runtime | `convert_isolated` | UNX-SR-07, NIST SC-39, CWE-250 |
| Helper installs a seccomp allow-list after reading stdin and before parsing: only its memory, threads, clocks and open pipes keep working, every other system call is refused; aborts if it cannot | `run_helper_main` → `isolation::self_imprison`, [`syscall_policy.rs`](../files/helper-sandbox-calls.md) | NIST SC-7, SC-39, AC-6, CWE-250, CWE-184 |
| Until then a second filter already refuses the network, io_uring, other processes and every file change | `isolation::pre_exec_plan` | NIST SC-39, CWE-693 |
| On Windows, instead of the two filters: the helper starts in an AppContainer with no capabilities (no network, none of the person's folders) and a Job Object (one process, 512 MiB of memory, a processor time limit); outside an AppContainer it refuses to parse | `sandbox_windows::spawn_docconv`, `run_helper_main` | NIST SC-39, AC-6, CWE-250, CWE-636 |
| Imprisonment is observed (a file open must fail) and an answer from a helper that could still open files is refused | `run_helper_main`, `parse_answer` | CWE-693 |
| Linux: the parent applies no-new-privs, die-with-parent, 2 GiB address space, 600 s CPU, zero file-size, 64 handles; refuses to spawn where it cannot enforce them | `isolation::pre_exec_hardening`, `require_spawn_hardening` | CWE-400, CWE-636 |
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
# The document goes through standard input (-d @-): as a command argument, a file of 100 KB or more is too long.
curl -s http://127.0.0.1:11436/v1/nexus/documents/ingest -H 'Content-Type: application/json' -d @- <<EOF
{"name": "report.docx", "document": "$(base64 -w0 report.docx)"}
EOF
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

- **Where the helper runs.** Linux x86_64 (seccomp) and, since 2026-12-25, Windows (AppContainer plus Job Object, the
  S2 converter's `sandbox_windows.rs`; since 2026-12-26 a new AppContainer for each file). On macOS and other Linux processors the parent refuses
  (`docconv-unavailable:platform`) instead of running the parser unconfined.
- **The Windows path has no archived test run yet.** The plan notes one conversion by hand on a Windows PC
  (2026-12-25); the PC check `NTI-PC-5` (all fixtures, and a file open that must fail) is still open.
- **No installer contains the helper.** Build it yourself (section 4) and put it next to `nexus-runtime`; without it
  office files, PDFs and e-books are refused (`docconv-unavailable`) on every system.
- **PDF tables (fixed 2026-12-12, `NTI-72`).** pdf-inspector sometimes merged the list after a table into the
  table and added an empty column. NEXUS now repairs that inside the helper (`pdf_table_repair.rs`: a "ghost" column
  that only the spilled rows use is moved back out as a list or paragraph, no word lost); on 48 self-made PDFs the
  table shape is kept 48/48 instead of 27/48 ([study](../research/nti72-pdf-tables.md)). Still open: in some
  untagged PDFs a heading right after a table is printed after the list that follows it (reading order).
- **Wired into `nexus-catdb teach`, the runtime catdb `teach` op and site learning** since 2026-12-12 (`NTI-71`,
  see [catdb-context.md](catdb-context.md) and [site-learning.md](site-learning.md)); all three run this same helper
  in its isolated child. The desktop file picker for catdb is `NTI-75`.
- **Scanned PDFs** are read by OCR since 2026-12-13 when Tesseract is installed (`NTI-104`, section 10); without
  Tesseract, or with `NEXUS_DOCCONV_OCR=off`, they are refused with page numbers as before.
- File reads before imprisonment: the helper reads stdin before its filter goes on, as the dream verifier does; it
  opens nothing in that window.
- The fixtures are small and self-written; recall on real-world documents is not yet measured (`NTI-1` gate on a
  larger public corpus stays open with E-NTI-45 in arena-nexus-engine).

## 7. Troubleshooting

| Message | Meaning | Fix |
|---|---|---|
| `helper-required:pdf:docconv-unavailable` | the runtime cannot find the helper | build it (section 4) and put it next to `nexus-runtime`, or set `NEXUS_DOCCONV_BIN` to its absolute path |
| `docconv-unavailable:platform` | neither Linux x86_64 nor Windows: the helper cannot be confined here | convert on Linux x86_64 or Windows |
| `docconv-unavailable:spawn` | the helper, or its sandbox, could not be started | check that the helper file is complete and can be started; on Windows AppContainer needs Windows 8 or later |
| `docconv-needs-ocr:pages=...` | those PDF pages are pictures and OCR is off, not installed, or found no text | install Tesseract 5 (`apt install tesseract-ocr`), or send the pages as images (`image` field, `nx:ocr`); see section 10 |
| `docconv-encrypted` | password-protected document | remove the password in the authoring app first |
| `docconv-resource-limit:<name>` | a safety limit was hit (zip bomb, deep nesting) | the file is refused on purpose; check where it came from |
| `docconv-malformed` / `docconv-missing-part` | the file is damaged or not what its extension says | re-export it from the authoring app |
| `docconv-too-large:...` / `converted-too-large:...` | over 32 MiB in, or over 2 MiB of Markdown for the index | split the document |
| `docconv-timeout` / `docconv-helper-crashed` | the parser hung or crashed (contained) | keep the file and report it; nothing outside the helper was affected |

## 8. Test evidence

- `crates/nexus-runtime/tests/nti45_docconv.rs` (7 tests) and unit tests in `doc_convert.rs` (5) and `documents.rs`
  (`converted_documents_are_stored_with_provenance_and_bounded`).
- Recall gate (self-written ground truth, 11 fixtures): NEXUS minimum 99.25 %, mean 99.93 %, every office/e-book
  table kept 4 × 3; MarkItDown 0.1.10 could not convert ODT, ODS or DOC. Since `NTI-72` the PDF table is kept 4 × 3
  too (run `2026-12-12_215601Z_docconv-recall_db12455`); PDF table gate: `2026-12-12_215530Z_docconv_db12455`.
- Hostile files: honest zip bomb refused `resource-limit:max_entry_bytes`, lying-size bomb `malformed`, XML nested
  100,000 deep `resource-limit:max_xml_depth`, billion-laughs and external-entity files produced 8 and 18 bytes
  (nothing expanded or fetched); each under 0.1 s.
- Seeded mutation fuzz: 4,400 mutated documents (400 per fixture), no crash, hang, broken answer or unimprisoned
  helper.
- HistoryTest runs are listed in [`CHANGELOG.md`](../CHANGELOG.md) under the 2026-12-12 NTI-45 entry.

## 9. HTML and JSON, natively (`NTI-1`)

### 9.1 Overview

Web pages saved as files and JSON exports are common things to teach NEXUS. Before this change they were refused
(`helper-required:html`). They are text formats, so they do not need the isolated helper: a small converter written
for NEXUS (`crates/nexus-runtime/src/html_markdown.rs`, standard library only) turns them into Markdown in the
runtime itself, on Linux, Windows and macOS alike.

- **HTML** becomes headings, paragraphs, nested lists, links, images (alt text), bold, italic, inline code, fenced
  code blocks, block quotes, rules and Markdown tables. The page head, scripts, styles, forms' buttons, frames and
  everything a reader cannot see are left out.
- **JSON** is checked, then re-indented (two spaces per level) inside a fenced `json` block. Key order, number
  spelling and string escapes stay exactly as written: the text is re-indented, never re-encoded (a full parse would
  sort keys and round very large numbers).

### 9.2 How it works

```mermaid
flowchart LR
  A[documents ingest / catdb teach / nexus-docconv CLI] -->|name ends .html .htm .xhtml .json| N[doc_convert::convert_native]
  A -->|office, PDF, e-book| H[isolated helper, sections 2-3]
  N -->|size check, BOM dropped, UTF-8 lossy| C[html_markdown: one forward pass / JSON validate + re-indent]
  C -->|Markdown, converter id nexus-html-1 or nexus-json-1| I[document index / catdb]
```

- `doc_convert::NATIVE_LABELS` (`html`, `htm`, `xhtml`, `json`) is a separate allow-list from the helper's
  `LABELS`; the helper never receives these labels. `convert_native` returns the same `Converted` record as the
  helper path, with converter id `nexus-html-1` or `nexus-json-1` and the SHA-256 of the input.
- Callers: `POST /v1/nexus/documents/ingest` (`document` field, and also the plain `text` field when the name ends
  in a native extension), the runtime catdb `teach` op, and `nexus-docconv FILE.html` (person mode converts native
  formats in the same process; `--formats` lists them after the helper formats).
- Site learning keeps its own page extractor (it also follows links and prefers `<main>`/`<article>`); NTI-1 gave it
  the same hidden-text rule (section 9.3).

### 9.3 How it is secure

Threat model: a hostile page or JSON file reaches NEXUS from a person, a shared folder or a crawl. It may hide
instructions for a model in text a reader cannot see, carry markup or `javascript:` links meant for a Markdown
viewer, or be shaped to make the converter slow or its output huge. Assets: the runtime process (it runs here, not
in a helper), the index and catdb contents, and the models that read them.

| Control | Where | Standard |
|---|---|---|
| In-process is reviewed against `UNX-SR-07`: that rule keeps **structured binary** parsers in the helper; this converter is our own std-only Rust with no `unsafe`, no recursion, no regex and no third-party parser, and JSON validation uses serde_json, which the runtime already runs on every request | `convert_native` doc comment | UNX-SR-07, CWE-1104 |
| Hidden content never reaches the Markdown: `hidden`, `aria-hidden="true"`, inline `display:none` / `visibility:hidden`, `<template>`, `<noscript>`, comments, scripts, styles, frames, SVG/MathML; same-name nesting is counted so text after a nested close stays hidden | `html_markdown.rs`, `nexus-sitelearn` `extract.rs` | OWASP LLM01 (indirect prompt injection) |
| Inert output: tags are never copied; a `<` from decoded text that could start a tag or autolink (`&lt;script&gt;`) is written `\<` outside code | `Md::text` | CWE-79 |
| Links and images keep only http(s), mailto and relative targets; `javascript:`, `data:`, `vbscript:`, `file:` and every other scheme become plain text | `safe_target` | CWE-79 |
| Code fences are longer than any backtick run inside, so code cannot close its own block | `fence_for` | CWE-79 (Markdown structure injection) |
| Input capped at 32 MiB before any parse; output capped at 16 MiB: the parse stops there and the file is refused `docconv-output-too-large`, never cut | `convert_native`, `Md::account` | CWE-400 |
| Growth is bounded: list/quote nesting 32 levels, tables 256 columns and 1,000,000 padded cells (nested tables count against the same output cap), JSON nesting 128 levels (`docconv-too-deep`), JSON validation iterative (no stack overflow on a million-deep array) | `html_markdown.rs` | CWE-400, CWE-674, CWE-770 |
| One forward pass, no backtracking; blank-line collapsing in one pass | `html_to_markdown_capped`, `collapse_blank_lines` | CWE-1333, CWE-407 |
| A converter panic becomes `docconv-parser-panic`, never a crashed request | `convert_native` (`catch_unwind`) | CWE-248 |
| Control characters removed; refusal codes are fixed words, never document text | `strip_controls`, `safe_code` | CWE-150, CWE-117, CWE-209 |

Writing code this way does not by itself make NEXUS compliant with any standard; formal compliance needs an
assessment.

### 9.4 How to use it

No build flag and no helper are needed.

```sh
nexus-docconv page.html                    # Markdown on stdout (the CLI itself still needs --features docconv to build)
nexus-docconv export.json -o export.md
curl -s http://127.0.0.1:11436/v1/nexus/documents/ingest -H 'Content-Type: application/json' -d @- <<EOF
{"name": "page.html", "document": "$(base64 -w0 page.html)"}
EOF
curl -s http://127.0.0.1:11436/v1/nexus/documents/ingest -H 'Content-Type: application/json' \
  --data '{"name":"note.htm","text":"<p>Compost bays need <b>turning</b> weekly.</p>"}'
curl -s http://127.0.0.1:11436/v1/nexus/catdb/op -H 'Content-Type: application/json' -d @- <<EOF
{"op": "teach", "db": "garden", "category": "events", "name": "page.html", "document": "$(base64 -w0 page.html)"}
EOF
```

The answer names the converter (`"converter":"nexus-html-1"`), and the index notes record `converted:nexus-html-1`.

### 9.5 Dependencies

None new. `serde_json` and `serde` (already runtime dependencies, validation only) and the standard library.

### 9.6 Limitations and known risks

- Text is decoded as UTF-8; a page in another encoding (for example a `windows-1252` `<meta charset>`) converts with
  replacement characters. NEXUS does not guess encodings.
- Only inline styles are read: an element hidden by a stylesheet class (`.sr{display:none}`) or by script is still
  converted. The page.html fixture's `<div class="banner">` shows the kind of chrome that stays.
- Navigation, cookie banners and footers are kept (they are visible text); site learning's extractor drops chrome,
  this converter does not.
- An unclosed tag (`<a href="x` to the end) or an unclosed comment swallows the rest of the file, as browsers do.
- Inline code containing a backtick is not re-fenced (block code is).
- Nested tables become text inside their parent's cell.

### 9.7 Troubleshooting

| Message | Meaning | Fix |
|---|---|---|
| `docconv-empty` | nothing visible was left (only scripts, hidden or empty elements) | check the file in a browser; a page that only builds itself with script has no text to learn |
| `docconv-malformed` | the JSON is not one valid value (trailing text, a missing bracket) | validate it with a JSON tool; NEXUS never indexes half a JSON file |
| `docconv-too-deep` | JSON nested more than 128 levels | flatten it, or index it as `.txt` |
| `docconv-output-too-large` | the Markdown would pass 16 MiB (very deep lists, huge padded tables, very deep JSON) | split the file |
| `docconv-too-large:N>33554432` | the file is over 32 MiB | split it |

### 9.8 Test evidence

- `crates/nexus-runtime/tests/nti1_html_json.rs` (4 tests: fixture recall and hidden text, 18 hostile shapes of
  about 3 MiB, documents route without the helper, catdb teach) and unit tests in `html_markdown.rs` (11),
  `doc_convert.rs` (`native_labels_are_separate_from_helper_labels`, `native_conversion_is_bounded_and_refuses_by_code`),
  `documents.rs` (`html_and_json_are_converted_natively_and_cited`) and `nexus-sitelearn` `extract.rs`
  (`hidden_text_is_not_learned`).
- Recall against self-written ground truth (`scripts/research/nti45_recall_compare.py ... report.html,page.html,data.json`):
  NEXUS 100 % on all three, tables kept 4 x 3; MarkItDown 0.1.10 also 100 %, but it copied the page.html hidden
  marker into its Markdown 4 times (the `display:none` instruction, the `hidden` paragraph, the `aria-hidden` span
  and the `<template>` text); NEXUS 0 times.
- HistoryTest runs: `2026-12-12_194547Z_docconv-html_90c4c5a` (unit + integration, 77/77),
  `2026-12-12_195206Z_docconv-html_90c4c5a` (regression of the NTI-45/NTI-71/runtime suites, 74 passed, 3 ignored) and
  `2026-12-12_195523Z_docconv-html_90c4c5a` (recall gate PASS, hidden-text leaks NEXUS 0 vs MarkItDown 4).

## 10. Scanned PDFs: OCR fallback (`NTI-104`)

### 10.1 Overview

A scanned PDF has pictures of pages instead of text, so the converter used to refuse it (`docconv-needs-ocr`). Since
2026-12-13 NEXUS reads such pages with Tesseract 5 (Apache-2.0) when it is installed, and stitches them between the
text pages in page order. Each OCR page is marked `<!-- page N: OCR (tesseract) -->`, and the converter id becomes
`anydoc-0.2.5-nexus-1-ocr-tesseract`, so anyone reading the Markdown (or a catdb citation) can tell which text was
read by OCR. Tesseract was chosen by measurement ([NTI-47 study](../research/nti47-ocr-study.md)): 1.5% median
character error rate against 13% for ocrs.

### 10.2 How it works

```mermaid
sequenceDiagram
  participant P as parent (runtime / CLI)
  participant H as nexus-docconv helper (imprisoned)
  participant T as tesseract (jailed child)
  P->>H: PDF bytes + --with-page-images
  H->>H: anydoc: pages 3, 7 need OCR
  H->>H: per-page text layer (pdf-inspector), largest image of pages 3, 7 (lopdf, no renderer)
  H-->>P: JSON: refused needs-ocr + page texts + page images (base64)
  loop each image
    P->>T: image on stdin (jail: no network, no file changes)
    T-->>P: text on stdout (capped)
  end
  P->>P: stitch pages in order, mark OCR pages
```

- **Images, not rendering.** A scan is one picture per page, so the helper takes the page's largest image object as
  it is: JPEG (DCTDecode) passes through untouched, CCITT Group 4 is wrapped in a one-strip TIFF (not decoded), and
  8-bit or 1-bit Flate/raw pixels (grey, RGB, CMYK, ICC-based) are turned into a grey PNG. Other encodings (JBIG2,
  JPX, Group 3, predictors, indexed colours) are named `unsupported-image-filter` / `unsupported-color-space`.
- **Code:** `crates/nexus-runtime/src/doc_ocr.rs` (helper side `collect_pages`, parent side `OcrTool`, `stitch`),
  `doc_convert.rs` (`convert_isolated_with`, `ocr_fallback`, answer fields `page_texts` / `ocr_images` /
  `ocr_skipped`), `isolation.rs` (`pre_exec_plan_read_only`, `with_extra_rlimits`).
- **Every caller gets it**: the `nexus-docconv` CLI, `POST /v1/nexus/documents/ingest`, catdb teach and site learning
  all go through `convert_isolated`, which turns the fallback on when Tesseract is found.
- A page the converter flags but that has no image (pdf-inspector sometimes doubts a real text page) is named
  `<!-- page N: no text layer; skipped (no-image) -->`, or keeps its text layer marked "flagged unreliable" when
  there is one. Before NTI-104 such a document was refused whole.

### 10.3 How it is secure

| Threat | Control | Standard |
|---|---|---|
| A crafted image exploits the image decoder | The PDF is still parsed only in the imprisoned helper (no files, no exec, no network); decoding happens in Tesseract, a separate child: no-new-privs, die-with-parent, the read-only seccomp filter (no network, no io_uring, no other processes, no file changes, files open for reading only; `Sandbox::ReadOnly`), best-effort user+network namespaces, `RLIMIT_FSIZE 0` (no byte can be written to any file), `RLIMIT_AS 2 GiB`, `RLIMIT_CPU 120 s`, `RLIMIT_NOFILE 64`, empty environment, cwd `/` | UNX-SR-07, NIST SC-39, CWE-250 |
| A hostile program is run instead of Tesseract | Absolute path from `NEXUS_TESSERACT_BIN` (a regular file) or the fixed `/usr/bin/tesseract`, `/usr/local/bin/tesseract`; never `PATH` or the working folder | CWE-426, CWE-427 |
| Argument injection through the language | `NEXUS_DOCCONV_OCR_LANG` must be `[a-z_]{3,16}` words joined by `+` (at most 4); anything else turns OCR off | CWE-88 |
| Decompression or size bombs | Pixel count (80 M), side (60,000), inflate output capped to the exact image size, 8 MiB per image, 24 MiB of images per document, 300 OCR pages, 1 MiB text per page, 120 s per page plus the overall timeout | CWE-400, CWE-409 |
| Forged or confusing output | Answer re-validated (version, label, converter, imprisonment); OCR text has control characters removed; reason codes are fixed words; OCR pages are marked, never passed off as a text layer | CWE-117, CWE-150, CWE-345 |
| Pages silently lost | Every page that could not be read is named in the Markdown with its reason | NIST SI-10 |

**Residual risk:** a compromised Tesseract can still read files that the person can read (it has no network to send
them to, but it could put them into the recognised text), and `exec` other programs, which inherit the same jail. A
mount namespace or Landlock (`path-confinement`, kernel dependent) would close both; tracked in the security log.
Creating an empty file, which the filter allowed until 2026-12-22, is refused now.

### 10.4 How to use it

```sh
sudo apt install tesseract-ocr            # Tesseract 5 + English; add e.g. tesseract-ocr-deu for German
nexus-docconv scanned-letter.pdf -o letter.md
NEXUS_DOCCONV_OCR_LANG=eng+deu nexus-docconv brief.pdf    # several languages
NEXUS_DOCCONV_OCR=off nexus-docconv scanned-letter.pdf    # old behaviour: refused with page numbers
```

### 10.5 Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| Tesseract (system package, not linked) | 5.3.4 tested | OCR, run as a jailed child | Ubuntu package; kept current by the OS |
| pdf-inspector | =1.27.2 | per-page text layer (helper only) | already in the lock via anydoc; OSV.dev 2026-12-13: none |
| lopdf | =0.45.0 | page image objects (helper only) | already in the lock via pdf-inspector; OSV.dev 2026-12-13: none |
| miniz_oxide, base64 | workspace pins | PNG zlib, answer encoding | already runtime dependencies |

### 10.6 Limitations and known risks

- Linux x86_64 only. The helper itself also runs on Windows, but Tesseract has no sandbox there, so scanned pages are
  not read (`ocr-unavailable:platform`).
- Layout is plain text per page: tables in scans come out as lines of words (Tesseract has no table model; the worst
  page in the NTI-47 study was a table).
- Pages built from many small images, or vector-drawn text with broken fonts, have no single page image; they are
  named, not read. A renderer-based path would need a PDF renderer in the helper (not taken).
- `--psm 3` (automatic layout) and the system's trained data are used as they are.

### 10.7 Troubleshooting

| Message in the Markdown or error | Meaning | Fix |
|---|---|---|
| `docconv-needs-ocr:pages=...` | OCR off, Tesseract not found, a bad `NEXUS_DOCCONV_OCR_LANG`, or no page gave text | install Tesseract or fix the variable |
| `<!-- page N: OCR failed (ocr-failed) -->` | Tesseract exited with an error (often a missing language pack) | install the language (`tesseract --list-langs`) |
| `<!-- page N: OCR failed (ocr-timeout) -->` | a page took over 120 s | split the PDF; check the image size |
| `<!-- page N: no text layer; skipped (unsupported-image-filter) -->` | JBIG2/JPX/Group 3 or predictor images | re-save the scan as JPEG/PNG/G4 |
| `<!-- page N: no text layer; skipped (no-image) -->` | the page has neither usable text nor an image | check the page in a viewer |

### 10.8 Test evidence

- `crates/nexus-runtime/tests/nti104_ocr.rs` (3 tests): the jail (a fake tool's write, delete, rename, mkdir and
  socket attempts all fail; the same script outside the jail succeeds at all of them), OCR off keeps the refusal and
  text PDFs are identical with OCR on/off, and real Tesseract reads Flate, JPEG, 1-bit and CCITT G4 scans.
- Gate run `2026-12-13_005900Z_docconv-ocr_94726d1` (PASS): 16 self-made pages x 2 variants x 4 encodings = 128
  scanned PDFs, all converted; median CER clean 1.4% (gate < 3%), simulated office scan 1.3-1.7%; mixed text + scan
  document keeps the text page and the order; 8 of 8 text PDFs that converted before are byte-identical, and the
  ninth (refused before because of one wrongly flagged page) now converts. First run `004613Z` failed only because
  its identity check compared that refusal with a conversion (dated note in the run).
- Tests run `2026-12-13_005825Z_docconv-ocr_94726d1`: nti104_ocr 3/3, nti45_docconv 7/7; unit tests run
  `2026-12-13_010721Z_docconv-ocr_94726d1`: 21/21 (doc_ocr, isolation, doc_convert).


## 11. Grounded front matter from a local model (`NTI-105`)

### 11.1 Overview

`nexus-docconv FILE --front-matter MODEL` puts a YAML block first in the Markdown with six fields: `title`,
`authors`, `date`, `type`, `organization` and `language`. A LOCAL model on the NEXUS runtime proposes them and NEXUS
keeps a value only when the document itself supports it, so the block never says something the document does not.
It is off by default. It came from the `NTI-60` study, where fixed rules reached 94% on their own templates but 51%
on unseen layouts.

### 11.2 How it works

1. The document is converted as usual (sections 2, 9 and 10).
2. The first 3,000 characters go to `POST {fm-endpoint}/v1/chat/completions` (temperature 0, 384 tokens) with the
   field instructions (`front_matter::prompt`, v4 since `NTI-149`). The model no longer picks the authors: it lists
   every person the text names as `people`, each with a role (writer, signer, contact, recipient, attendee, quoted,
   mentioned). NEXUS keeps the people whose role is not on the fixed list `NON_AUTHOR_ROLES`; at most 40 entries
   are read. A person listed twice, or with a role of the model's own ("note-taker"), counts as an author when any
   of their roles is an author role.
3. The answer is parsed with serde_json and shape-checked: strings up to 300 characters, ISO `YYYY-MM-DD` date, the
   type from a fixed list (`DOC_TYPES`), an ISO 639-1 language code.
4. Grounding (`front_matter::ground`): the title, each author and the organisation must appear in the document after
   normalising case, quotes, Markdown marks and spaces; the date must parse from a span of the text (numeric,
   written and several languages' month names). Type and language are classifications from fixed lists and are not
   grounded. Values that fail are removed and named under `dropped:`.
5. Document rules then tidy and fill gaps (`front_matter_signers.rs`, `NTI-145`). Every value they add is a span of
   the document, and they read only its first 3,000 and last 1,500 characters:
   - **Authors, tidied:** honorifics (Dr., Frau, Mme, Sir, "i. A." ...), text after a comma, a job title glued to a
     name and the organisation glued to a signer by a joined line are cut; an initial ("K. Alderton") becomes the
     full name when the document writes it; a result that is not a personal name (a mailbox, "box office") is
     dropped. A person who is only quoted ("said chief executive ...") or only addressed ("To:", "Cc:") is dropped
     when another author remains, and a person who is only a contact is dropped when the document has a writer or
     signer (`NTI-149`).
   - **Authors, filled:** only when the model names no usable author, names come from contact and signer lines
     ("Contact presse :", "Opgesteld door", "Approved by") in seven languages and from the line after a closing
     formula, then from the last line of the form "Label: Personal Name". Mailboxes, departments and company names
     never count. Since `NTI-149` these rules are the fallback, not the main path (11.8 has the comparison).
   - **Title:** when it is missing, dropped, or only says "Press release", the document's own headline or subject
     line is used.
6. Titles no list knows (`NTI-151`). An abbreviation with a dot or an ordinal sign ("Geom.", "Dña.", "Eng.º") and
   an article ("The Reverend ...") in front of a name are cut by their shape. For every remaining author of three
   or more words (at most three per document) the model gets one more short question
   (`front_matter::title_prompt`): which words are a title, rank, office or degree, and which are the name. The
   answer is accepted only when it is the same name with whole words removed and at least two words left
   (`front_matter_signers::trimmed_to`); otherwise, or when the request fails, the name stays as it was. A given
   name that is also a title word (Dean, Earl, Prince, Duke, King, Bishop ...) is never cut.
7. The organisation (`NTI-152`). When the first answer has no organisation that the document contains, or the document
   is a report, an invoice or a letter (they usually name a customer too), the model gets one more question
   (`front_matter::organisation_prompt`): every organisation in the text with its role. At most 20 are read. The first
   answer stays unless the document does not contain it, or the list calls it a client and names an issuer. A listed
   organisation is taken out of the authors. A failed request leaves the first answer as it was.
8. `NTI-153`, rules after the answers. A customer ("client" in the list of organisations, or a name only after "Cliente:",
   "Kunde:" ...) is not an author. A listed organisation beside a person is not an author and can become the issuer. Both
   hold only when the list names an issuer. A name that only follows a picture credit ("drawings by") goes while another
   name remains. For minutes, two or more names on the last lines of the form "Label: Name" are the authors. Dates with an
   ordinal ("1° luglio 2025") or hyphens ("31-10-2025") are read, and when the model gives no usable date, one from the
   document's own date label ("Factuurdatum:") is used, never from a due or delivery date.
9. The block ends with `generated: "local-model <id>"`.

```yaml
---
title: "Quarterly safety review"
authors: ["Priya Nair"]
date: "2025-09-01"
type: "report"
organization: "Eastmoor University"
language: "en"
generated: "local-model qwen2.5-7b-instruct-q4_k_m"
dropped: [authors]
---
```

### 11.3 How it is secure

| Threat | Control | Reference |
|---|---|---|
| Document text sent off the machine | `--fm-endpoint` must be `http(s)` to a loopback host without user info; anything else exits 64. Since 2026-12-22 the client uses no proxy (whatever `HTTP_PROXY` or `ALL_PROXY` say), follows no redirect, checks the address again and pins `localhost` to 127.0.0.1 and ::1; 300 s timeout. Before that date a proxy setting or a redirect received the text (`docs/SECURITY-LOG.md`) | NIST SC-7, CWE-918, CWE-200, CWE-441, CWE-601 |
| The model invents a value | every kept name, title, organisation and date must be found in the document; others are dropped and named | OWASP LLM09 |
| A hostile or wrong role makes someone an author | roles only choose CANDIDATES; each must still be a personal name found in the document, and at most 40 people and 10 authors are read | CWE-20, CWE-400, OWASP LLM09 |
| The title question lets the model rewrite a name | its answer may only remove whole words from a name that is already grounded; two words must remain; at most 3 questions per document, 64 tokens each; the name enters the question as a JSON string | OWASP LLM09, CWE-20, CWE-400, CWE-116 |
| The organisation question brings in a name the document does not have | the name must be in the document and is grounded again; at most 20 entries, one question per document | OWASP LLM09, CWE-20, CWE-400 |
| Hostile model output | serde_json only, allow-listed shapes and lengths, control characters removed; answer body capped (1 MiB) | CWE-20, CWE-400, OWASP LLM05 |
| A title adds YAML keys or ends the block | every value is a double-quoted, escaped scalar; newlines and tabs become spaces | CWE-116 |
| A failed model call silently drops the block | the conversion is refused (exit 2) instead of writing a document without the block the person asked for | CWE-754 |
| Overreliance on generated fields | `generated:` names the model; `dropped:` lists what was removed | OWASP LLM09 |

### 11.4 How to use it

```sh
nexus-runtime serve --models-dir ~/models --port 11436          # any OpenAI-compatible NEXUS runtime on loopback
nexus-docconv minutes.docx --front-matter qwen2.5-7b-instruct-q4_k_m -o minutes.md
nexus-docconv report.pdf --front-matter qwen2.5-7b-instruct-q4_k_m --fm-endpoint http://127.0.0.1:11561
```

### 11.5 Dependencies

No new crate: serde_json and reqwest through `nexus-tls` are already runtime dependencies. Model used for the gate:
Qwen2.5-7B-Instruct Q4_K_M (Apache-2.0, sha256 `65b8fcd9...1423`), weights not committed.

### 11.6 Limitations and known risks

- **Latest gate NOT met** (2026-12-26, set 8, `NTI-153`): authors 85.4% (41 of 48; target 90%), organisation
  79.2% (target 85%), overall 88.5% (target 90%); see 11.8. With 48 documents one document is 2 points,
  so the true rate can be several points higher or lower.
- **A harmless document can be refused.** The runtime's broad child-safety word screen, which can be switched off
  (`docs/features/child-safety-broad-screen.md`), is a list of words and does not understand a text. A refused
  document stops the conversion with `front-matter-model-status:400`. In set 7 it refused a Spanish festival notice
  with "menores de 18 años" and "Asociación Cultural Sexta Cuerda", because "Sexta" (sixth) begins with "sex". That
  pair passes since 2026-12-22 (`NTI-154`); other harmless texts can still be refused (section 6 of that page).
- A title that is also a usual given name ("Bishop Carter Lane", "Earl Thomas Reed") stays in front of the name.
- The model reads only the first 3,000 characters. The document rules also read the last 1,500 characters, so they can
  find a signer at the end; anything between those two parts is missed.
- Grounding checks that a value is IN the document, not that it is the RIGHT value (a recipient's name is grounded
  but wrong); type and language are not grounded.
- Set 7 took 93 s per document (p50 88 s, p95 169 s) with the organisation question. The question itself
  takes about 20 s; why the rest was slower than set 6 was not established.
- Before that question: about 59 s per document on 4 CPU cores with a 7B model (set 6: p50 60 s, p95 79 s; 225 CPU-seconds per document;
  the runtime holds about 8 GiB, 13 GiB at its peak while loading). Set 5 took 51 s before the title question was
  added; the documents differ, so the difference is only a rough cost of that question. The 1.5B model is faster
  but scored 80% on set 1. The document rules add no measurable time.
- `catdb teach` does not call it yet (off by default anyway).

### 11.7 Troubleshooting

| Error (stderr) | Meaning | Fix |
|---|---|---|
| `--fm-endpoint must be a loopback http(s) URL` (exit 64) | the endpoint is not on this machine | use `127.0.0.1`, `[::1]` or `localhost` |
| `refused: front-matter-model-unreachable` (exit 2) | the runtime is not running, or is offline | start it; `POST /v1/nexus/offline {"offline_mode":false}` |
| `refused: front-matter-model-status:404` | the runtime does not know the model id | use the id from `GET /v1/models` |
| `refused: front-matter-model-status:400` | the runtime refused the text, for example by a safety screen | see the runtime's log for the rule; 11.6 has a known false flag |
| `refused: front-matter-bad-model` | the id has characters outside `[A-Za-z0-9._:-]` | use the id as listed |
| many `dropped:` fields | the model wrote values the document does not contain | normal for scans and short notes; check the document |

### 11.8 Test evidence

- Privacy test `crates/nexus-runtime/tests/front_matter_stays_local.rs` (proxy variables set, redirects offered,
  addresses that are not local): `HistoryTest/runs/2026-12-22_145222Z_front-matter-stays-local_2a98adb` (3 passed).
- Unit tests in `crates/nexus-runtime/src/front_matter.rs` (parsing, shapes, grounding, YAML escaping, loopback check,
  headline fallback).
- Gate script `scripts/research/nti105_front_matter_gate.py` with two sets: set 1 (development: 30 self-made +
  12 NTI-60 held-out documents, `tests/fixtures/nti105/docs.py`) and set 2 (the gate: 40 fresh documents in 9
  languages, `tests/fixtures/nti105/heldout2.py`, written after set 1 was inspected and never used to change the prompt).
- `HistoryTest/runs/2026-12-13_020813Z_front-matter_02a7265` (1.5B, v1, set 1: 80.2%, fail) and
  `..._020812Z_front-matter_02a7265` (7B, v1, set 1: 81.75%, fail).
- `HistoryTest/runs/2026-12-13_024455Z_front-matter_d274c8b` (7B, v2, set 1: 90.48%, development only).
- **Gate** `HistoryTest/runs/2026-12-13_024400Z_front-matter_d274c8b` (7B, v2, set 2): **86.67%, FAIL**; title 87.5,
  authors 65, date 90, type 90, organisation 87.5, language 100; **0 ungrounded values**; 4/4 non-loopback endpoints
  refused. The follow-up (authors from signature lines, honorifics) is plan row `NTI-113` and must be judged on a
  new set 3.
- `HistoryTest/runs/2026-12-20_121148Z_front-matter-nti113_eeb8abe` (7B, set 3, `NTI-113`): 82.6%, authors 50%, FAIL.
- **Gate** `HistoryTest/runs/2026-12-22_084731Z_front-matter-nti145_b699c15` (7B, prompt v3 + document rules, set 4, `NTI-145`): overall
  **92.0%**, authors **77.1%, FAIL**; title 97.9, date 100, type 89.6, organisation 87.5, language 100; 4/4
  non-loopback endpoints refused. One date was flagged ungrounded by the gate script only (its month table lacked
  Dutch "maart"; the date is written in the document). Set 4 (`tests/fixtures/nti105/heldout4.py`, 48 documents,
  committed before any `NTI-145` code) is now spent; the next gate is plan row `NTI-149` on a new set 5.
- Unit tests in `crates/nexus-runtime/src/front_matter_signers.rs` (signers in several languages, mailboxes and
  prose refused, bounded window, roles and quoted people, headline);
  `HistoryTest/runs/2026-12-22_094048Z_front-matter-nti145-unit_e88f5e9` (14 passed).
- **`NTI-149` comparison, more phrases against model roles.** On set 4 while approach B had not seen it:
  approach A (prompt v3, rules and phrases; tuned to 95.5% authors on set 3) scored authors **77.1%**; approach B
  (prompt v4, the model gives each person a role) scored **85.4%** with no rules and **89.6%** with the rules as
  fallback. General fixes from set 4 as development data (a person listed twice, "To:"/"Cc:" people, contact beside
  a writer, glued organisation, label fallback) then gave 97.9% on set 4 and 100% on set 3 (replays of stored model
  answers). B costs about 6 s more per document and no extra memory.
- **Gate** `HistoryTest/runs/2026-12-22_113242Z_front-matter-nti149_da57770` (7B, prompt v4, set 5, `NTI-149`): overall **93.1%**, authors
  **85.4%** (41 of 48), **PASS**; title 97.9, date 100, type 89.6, organisation 85.4, language 100; 0 ungrounded
  values; 4/4 non-loopback endpoints refused; mean 50.6 s per document (p50 47.9, p95 66.2), 193.8 CPU-seconds per
  document, runtime peak 13,119 MiB. Run once. Set 5 (`tests/fixtures/nti105/heldout5.py`, 48 documents, committed
  in 8ddb5edf before any `NTI-149` code or run) is now spent. No word known only from set 5 was added to the rules.
- `HistoryTest/runs/2026-12-22_121524Z_front-matter-nti149-unit_da57770` (16 unit tests passed: roles, people listed twice,
  addressed people, label fallback, tidy-up).
- **Gate** `HistoryTest/runs/2026-12-22_125413Z_front-matter-nti151_aba3e5a` (7B, prompt v4 and the title question, set 6, `NTI-151`):
  overall **92.0%**, authors **89.6%** (43 of 48, target 90%), **FAIL**; title 97.9, date 100, type 89.6,
  organisation 75.0, language 100; 0 ungrounded values; 4/4 non-loopback endpoints refused. Run once. One title was
  left on a name; no given name was cut. Set 6 (`tests/fixtures/nti105/heldout6.py`, 48 documents, committed in
  60e4f1a8 before any `NTI-151` code or run) is now spent.
- **Gate** `HistoryTest/runs/2026-12-22_171915Z_front-matter-nti152_8f76568` (7B, title and organisation
  questions, set 7, `NTI-152`): authors **89.6%** (43 of 48, target 90%), **FAIL**; organisation 91.7, overall
  **90.6**, title 85.4, date 91.7, type 87.5, language 97.9; 0 ungrounded values; 4/4 non-loopback endpoints refused.
  Set 7 (`tests/fixtures/nti105/heldout7.py`, 48 documents) was written by a separate helper that did not see the
  rules or the earlier sets, and committed in d15f186b before any `NTI-152` rule. The test recorder's one-hour limit
  stopped the first part after 40 documents (`HistoryTest/runs/2026-12-22_161835Z_front-matter-nti152_8f76568`); their
  saved answers were kept unread and the last 8 were asked with the same program and rules, so each document was asked
  once. Set 7 is now spent.
- `HistoryTest/runs/2026-12-22_174935Z_front-matter-nti152-unit_7ba3a3e` (unit tests and the privacy test).
- **Gate** `HistoryTest/runs/2026-12-26_122946Z_front-matter-nti153_98a3c34` (7B, set 8, `NTI-153`): authors **85.4%** (41 of 48, target 90%), organisation 79.2 (target 85), overall **88.5** (target 90), title 83.3, date 93.8, type 89.6, language 100.0; 1 ungrounded values. **FAIL**. 4/4 non-loopback endpoints
  refused; mean 103.3 s per document (p50 88.48, p95 182.86), 368 CPU-seconds per document on the last 19 (the
  report divides that part by all 48). Every document was asked once: a machine
  restart on 2026-12-22 stopped the first part after 29 documents, the answers stayed unread, and the same program finished the rest.
  The gate ran the rules of 98a3c34d. The code on main also holds rules that another contributor wrote for the same gaps (#573); both were
  joined before the score existed, and gave the same output on 130 documents of the spent sets with saved model answers. The joined
  version itself was not scored on set 8.
  The one value the gate could not find is the title of h01, "Re: Winter shift bids ...": the label and the subject stand in two
  cells of one table row and the model joined them, so nothing was invented, but it counts as a failure. A clear fault left in the
  reading of minutes: in h36 the words "La Presidente" and "Il Segretario" were taken for names. No rule was changed after this run.
  Set 8 (`tests/fixtures/nti105/heldout8.py`, 48 documents) was written by a separate helper that saw neither rules nor
  earlier sets, and committed in 316f6fc4 before the rules (98a3c34d). It is now spent.
- `HistoryTest/runs/2026-12-26_133757Z_front-matter-nti153-unit_47763ac` (unit tests and the privacy test for `NTI-153`).
- `HistoryTest/runs/2026-12-26_135500Z_runtime-nti153-local-ci_29a44ae` (all tests of the runtime crate and the other checks run before the pull request).
- Set 6 was **not fully blind**: the shape rule accepts "º", "ª" and the article "Le", which its author knew from
  writing set 6. Checked after the run: the title question alone cuts the title in those three documents (f08, f13,
  f17), so the score does not depend on it. A future set should be written by someone who does not write the rules.
- On spent sets the title step fixed all 6 title misses of set 5 and changed no author on sets 3 and 4. On 26
  made-up names it kept 13 of 13 ordinary double given names and cut 8 of 8 titles; it cut 5 of 5 given names that
  are also titles until the guard list was added.
- `HistoryTest/runs/2026-12-22_134810Z_front-matter-nti151-unit_aba3e5a` (18 unit tests passed).
