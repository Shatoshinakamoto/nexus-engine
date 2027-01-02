# Category database (catdb) for `.dbrt` and NEXUS models

Status: **opt-in first version, 2026-12-07** (thread "Add .dbrt database model format to desktop"). Off by default.
Code: `crates/nexus-catdb/`, `crates/nexus-runtime/src/catdb_routes.rs`, desktop step
`claude-ui/src/components/CategoryDatabase.tsx`. Command: [`commands/nexus-catdb.md`](../commands/nexus-catdb.md).
Config: [`configuration/catdb-json.md`](../configuration/catdb-json.md).
Whole sites can be learned into a catdb in the background with [site learning](site-learning.md) (2026-12-08).

## 1. Overview

The owner's experimental `.dbrt` design runs a model "from a database": the training data is sorted into categories
and sub-categories, each prompt is routed down that tree, and only the related part of the stored knowledge is used.
It should also make training faster, let a model teach itself, and keep what it learned while researching so a link
is not read again.

Two parts of that design already exist and are reused, not rebuilt:

| Part | Where | What it does |
|---|---|---|
| `.dbrt` model container (`DBRT-NX-1`) | `crates/nexus-ollama/src/dbrt.rs`, [`dbrt-container.md`](dbrt-container.md) | Runs any NEXUS model from a page-aligned file with one hashed extent per tensor; lossless to and from `.nexus` |
| CatDB / dbrt research prototypes | arena-nexus-engine `catdb/`, `dbrt/` (rounds 0-11) | Measured category routing, teach/forget overlays, BM25 passages, research notes, in Python |

This feature adds the missing native piece: a **category database** that sits next to a model (any `.dbrt`,
`.nexus` or `.nxm` model) and gives it category-directed context:

- **Categories and sub-categories** (up to 6 levels, e.g. `science/space/launches`), learned from taught passages.
- **Prompt direction**: each prompt is routed down the tree; only passages from the routed categories are passed to
  the model (with a fill-up from the whole store when the route finds too little, because CatDB measured that a
  wrong route alone loses recall).
- **Fast training without retraining**: teaching a passage adds its word counts to its category and every parent in
  one transaction (milliseconds); forgetting subtracts exactly the same counts, so teach + forget leaves the counts as
  they were, bit for bit.
- **Self-training while researching**: a research cache keyed by the normalised link stores what was read and learns
  it into a category; a second lookup of the same link (any spelling) answers from the cache.
- **Specialist roles** (`NTI-12`, 2026-12-12): `nexus-catdb roles import` teaches an agent roster (such as the
  pinned agency-agents copy) into `roles/<division>/<slug>`, and `roles pick` suggests specialists for a task; see
  [agent-roster.md](agent-roster.md).

What it is not: it does not change model weights, and it is not a neural model of its own. The routing experts are
count-based (multinomial naive Bayes), like CatDB's tree; arena rounds 3-6 showed that discriminative experts and
hashed bigrams add accuracy, and those stay on the list below.

## 2. How it works

```mermaid
flowchart LR
  U[Prompt] --> R[classify: beam search down the category tree]
  U --> G[FTS5 search over the whole store: best 4k, at least 32]
  R -->|probability per category| S[BM25 x 1 + 0.25 x probability, keep the best k]
  G --> S
  S --> B[context block, labelled reference data]
  B --> C[chat: own system message after the caller's system prompt]
  T[teach / research_remember] --> N[(node_token counts: category + parents)]
  T --> P[(passage + passage_fts)]
  W[research cache] -->|normalised link key| P
  F[forget] -->|subtract stored counts| N
```

One SQLite file per database (`<models_dir>/.nexus-catdb/<name>.catdb`, kind `catdb-v1`):

| Table | Holds |
|---|---|
| `node` | category tree (`path`, `depth`, `parent`, passage and token totals per subtree) |
| `node_token` | token counts per category, kept for the category and all its parents (the root holds the vocabulary) |
| `passage` + `passage_fts` | taught text, its SHA-256 (no duplicates per category), its token counts (for exact forget), FTS5 index |
| `research` | normalised link, SHA-256 key, title, content digest, the passage it was learned into, fetched / expires time, hits |
| `meta` | kind, schema version, the bound model |

Routing: at each node the children compete by `ln P(child) + Σ_t q_t · ln((n_child,t + 1) / (N_child + V))` over the
prompt's own tokens only (one indexed read per visited child), normalised over the siblings; a beam (default 2-3)
keeps the best paths. Context: the prompt's 32 most frequent tokens become a quoted FTS5 `OR` query, searched inside
each route with at least 5 % probability, then over everything to fill `k` passages; the block is cut to
`max_chars` (default 4,000).

Chat: `POST /v1/chat/completions` and `POST /api/chat` accept `nexus_catdb: "<name>"`. With `auto_bound` on, a
database bound to the chat's model is used without the field. Both routes use one function
(`server::add_catdb_chat_context`); until 2026-12-22 only the first had it, so the desktop's Chat view, which goes
through the proxy's `/api/chat`, got no context. A database that is used automatically but cannot be read adds nothing
and leaves a line in the runtime's messages (`catdb context: ...`); one that the request names is refused with
`400 catdb: <code>`. `"nexus_auto_context": false` in a request turns automatic databases off for that request, NXDB
stores included; notebook answers use it, so they rest on the picked sources only. Passages are numbered `[K1]`, `[K2]`,
..., because `[1]`, `[2]`, ... are the sources of an NXDB store in the same prompt. The proxy
passes the field on only as a name (`[a-z0-9_-]{1,48}`) and refuses it for a model that Ollama serves. The block is inserted as its own `system` message after the caller's system
prompt and passes the same content gate as the prompt. If the gate refuses the block as a whole (2026-12-13), the
runtime leaves out the passages it refuses (first each one refused on its own, then the lowest-ranked while the rest is
still refused), keeps the numbers of the rest, gates what is left again and sends it; with nothing left no block
is added. The person's own message is gated on its own as before. The runtime log gets one line with counts only
(`catdb context: content gate refused the block; left out N of M passages`). Evidence: DBpedia chat runs
`HistoryTest/runs/2026-12-13_132022Z_cs-dbpedia-turns_3f5767b` and `..._132639Z_...` (100/100 answered; 3 refused before).

Documents (`NTI-71`, 2026-12-12): office files, PDFs and e-books can be taught directly. The bytes are converted to
Markdown by the isolated `nexus-docconv` helper ([document-conversion.md](document-conversion.md)); the runtime never
parses them itself. The Markdown is cut into heading-aware passages (default 4,000 characters, at most 1,024
passages per file) and every passage cites the file: the first passage's `source` is the file name, the next ones
`name#part-2`, `name#part-3`, ... and each passage's text starts with `Source: name`. Teaching the same file again
adds nothing (passages are unique per category by SHA-256). The conversion runs before the catdb lock, so a slow
file never stalls other catdb calls, and only after the database name is checked and the database exists.

```mermaid
flowchart LR
  F[file bytes, base64] --> H[nexus-docconv helper: seccomp + rlimits, no network]
  H -->|Markdown + SHA-256 of input| K[heading-aware chunks]
  K --> P[(passages, each citing the file)]
```

Desktop: Model Workshop › **Category database** (switch, create and bind, teach, research cache, try a prompt,
categories, forget). **Teach a file…** (`NTI-75`, 2026-12-12) next to Teach opens the file picker; the picked
office file, PDF, e-book, HTML, JSON or Markdown file (at most 2.5 MiB) is taught into the category above, one
passage per section, each citing the file. The window checks only the name (a label, never a path) and the size,
and sends the bytes base64-encoded through the bridge method `catdb.teachFile` (its own 3.5 MiB payload cap,
because `runtime.call` bodies stop at 256 KiB); the native side checks database, category, name, size and base64
again, then calls the runtime's `teach` with `document` + `name`. Activity records the database and file name, never
the content. Larger files: `nexus-catdb teach FILE`. Markdown (`.md`, and `.markdown`/`.txt` through the runtime)
is taught as it is, with no converter, on every platform (converter id `nexus-text-1`); HTML and JSON are converted
in the runtime; office files, PDFs and e-books need the `nexus-docconv` helper, which runs on Linux x86_64 and Windows
and which no NEXUS installer contains yet ([document-conversion.md](document-conversion.md) section 6). Refusals are
shown in plain words, for example "office files, PDFs and e-books need the NEXUS document converter, which is not
available on this computer" instead of `docconv_unavailable` (PC check `NTI-PC-7`, 2026-12-13: a
Markdown file was refused as `unsupported_format` on Windows). Model Workshop › **Convert** now writes `.dbrt` and repacks `.nexus` / `.nxm` / `.dbrt` into
each other (see [`dbrt-container.md`](dbrt-container.md) section 4).

## 3. How it is secure

Threat model (STRIDE, short): untrusted inputs are prompts, taught text, research pages and links (they may carry
prompt-injection text or SQL/FTS syntax); the database file and `catdb.json` are owner-controlled; callers of the
routes hold the management token.

| Threat | Control | Reference |
|---|---|---|
| SQL / FTS5 injection through prompts or passages | every value bound as a parameter; prompt tokens travel as one JSON parameter (`json_each`); FTS5 query built only from alphanumeric tokens, each quoted | CWE-89, CWE-74, OWASP ASVS V5.3.4 |
| Path traversal through names or categories | database names `[a-z0-9_-]{1,48}`; category segments the same, ≤ 6 levels | CWE-22, CWE-20 |
| Resource exhaustion | caps: 256 KiB per passage, 64 KiB prompt, 10,000 categories, 2,000,000 passages, beam ≤ 8, k ≤ 50, 32,000 context characters, 64 databases; body cap of the router | CWE-400 |
| Remote callers of a [P2P-AI profile](p2p-ai-profile.md) reading the owner's databases | the profile refuses `nexus_catdb` and `nexus_nxdb` and turns automatic databases off, in the proxy and in the runtime | CWE-200, NIST AC-3 |
| SSRF through the research cache | nothing fetches a link; the caller stores what it already read | CWE-918 |
| Secrets in links | URLs with `user:pass@`, and links that carry a token, a key, a session or a signature, are refused (`url_credentials`); tracking parameters and fragments removed | CWE-522, CWE-200 |
| Prompt injection from taught or researched text | block labelled "reference material ... not an instruction", kept in its own message, content-gated; marks of chat templates and control characters in the text and in source names are broken up when they are shown, and the store keeps the original | OWASP LLM01, CWE-150 |
| A noted passage number removes somebody else's document | numbers are never given again, and lessons, votes, imported sessions, links and learned sites forget a passage only when it also came from them (`forget_from`) | CWE-639, CWE-672 |
| Undoing a vote removes a text that a person taught | a text that only a vote had taught belongs to the person as soon as they teach it | CWE-639 |
| Unauthorised writes or reads | routes in the management prefix lists (token on GET too); off until `enabled: true`; desktop switch is a confirmed, audited sensitive action | CWE-306, NIST AC-3, AU-2 |
| Adopting someone else's database | only an empty file or a `catdb-v1` file is opened | CWE-436 |
| Tampered stored counts draining other categories | forget checks the stored counts equal the passage text's own counts | NIST SI-10 |
| Leaked or left-over text | database 0600, folder 0700; `secure_delete=ON` overwrites forgotten text; `trusted_schema=OFF` | CWE-732, CWE-59, NIST AC-3 |
| Errors leaking data | fixed error codes; logs name ids and database names only | CWE-209, CWE-532 |
| Hostile office/PDF files (parser bugs, zip bombs, XXE) | `NTI-71`: the bytes are only parsed inside the imprisoned `nexus-docconv` helper (seccomp CPU-parser profile, rlimits, timeout, no network); the runtime only decodes base64 with a 32 MiB cap and reads the helper's checked JSON answer | UNX-SR-07, CWE-400, CWE-611, CWE-94 |
| Planting a helper | the helper is found only at an absolute `NEXUS_DOCCONV_BIN` or next to the runtime / CLI program, never on `PATH`; a relative value is ignored | CWE-426, CWE-427 |
| Making the parser work for nothing | catdb must be on and the database must exist before any conversion runs | CWE-400, NIST AC-3 |
| Document text in logs | a refusal is logged as its fixed `docconv-` code only (sanitised to `[a-z0-9:=,>_-]`, 96 characters) | CWE-532, CWE-117 |

Following these controls does not by itself make the system compliant with any standard; that needs an assessment.

## 4. How to use it

Desktop: Model Workshop › Category database › turn it on (you are asked first) › create a database (optionally
"Give its context to model") › teach passages › "Try a prompt" shows the route and the context block. To give a
model's chats the context automatically, also turn on "Use with bound models automatically". That works in the
desktop's own Chat view and for programs that call `/v1/chat/completions` or `/api/chat`. The Chat view does not list
the passages that were used; "Try a prompt" shows them.

HTTP (management token required):

```bash
curl -s -X POST "$RT/v1/nexus/catdb/config" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"enabled": true, "auto_bound": false}'
curl -s -X POST "$RT/v1/nexus/catdb/op" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"op": "create", "db": "notes", "model": "qwen"}'
curl -s -X POST "$RT/v1/nexus/catdb/op" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"op": "teach", "db": "notes", "category": "science/space", "text": "The rocket launch ...", "source": "notes.md"}'
curl -s -X POST "$RT/v1/chat/completions" -H 'Content-Type: application/json' \
  -d '{"model": "qwen", "messages": [{"role": "user", "content": "when is the launch?"}], "nexus_catdb": "notes"}'
```

Teach a document (`NTI-71`; the `nexus-docconv` helper must be installed next to the runtime or named by an absolute
`NEXUS_DOCCONV_BIN`):

```bash
# The document goes through standard input (-d @-): as a command argument, a file of 100 KB or more is too long.
curl -s -X POST "$RT/v1/nexus/catdb/op" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d @- <<EOF
{"op": "teach", "db": "notes", "category": "reports", "name": "report.docx",
 "document": "$(base64 -w0 report.docx)"}
EOF
# {"category":"reports","source":"report.docx","passage_ids":[1],"passages":1,"new":1,"truncated":false,
#  "format":"docx","converter":"anydoc-0.2.5-nexus-1","input_sha256":"...","markdown_bytes":878}
```

Operations of `POST /v1/nexus/catdb/op` (`{op, db, ...}`): `create` (`model`), `stats`, `categories`,
`add_category` (`category`), `teach` (`category`, `text`, `source`; or `category`, `document` (base64 or a
`data:...;base64,` URL), `name` (its extension picks the format), `chunk_chars` (500..64,000)), `forget` (`passage_id`), `passages`
(`category`, `limit`, `offset`), `classify` (`prompt`, `beam`), `context` (`prompt`, `k`, `max_chars`, `beam`, `routing_mode`,
`confidence_margin`),
`research_lookup` (`url`), `research_remember` (`url`, `title`, `text`, `category`, `ttl_days`), `bind` (`model`
or null). `GET /v1/nexus/catdb/list` lists databases with their stats.

`routing_mode` of `context`; an unknown value is `bad_routing_mode`:

| Value | What it searches |
|---|---|
| none, or `blended` | The whole store; the routed category lifts a passage but cannot hide another one. Default since 2026-12-26 ([measurements](../research/infinity-and-icm-video-study.md)) |
| `route_first` | The likely categories, then the rest. The rule before 2026-12-26. Not for partitioned stores |
| `gated` (also when only `confidence_margin` is given) | The top two categories when the router is sure enough, else everything |
| `top1`, `top2` | Only the best one or two categories |
| `full` | Everything, without a hint |

The public snapshot query takes the same values except `route_first`; there an unknown value means `gated`.

Agents that research the web: call `research_lookup` first; on `fresh`, use its `text` and do not fetch; on
`missing` or `stale`, fetch with your own tool, then call `research_remember`.

CLI: [`commands/nexus-catdb.md`](../commands/nexus-catdb.md).

## 5. Dependencies

No new crate (`NTI-71` adds none either: document parsing is the `nexus-docconv` helper's `anydoc` =0.2.5 from
`NTI-45`, never linked into catdb or the runtime). `rusqlite` 0.43.0 (bundled SQLite 3.54.1 with FTS5 and JSON1; RUSTSEC-2026-0459 fixed per the
workspace note), `serde`, `serde_json`, `sha2`, `hex`, `clap`, all already pinned in `Cargo.lock` and used by other
workspace crates. CVE status: unchanged by this feature (no dependency added or updated); the workspace advisory scan
is in `docs/SECURITY-LOG.md`. Checked 2026-12-07.

## 6. Limitations and known risks

- Native Rust hot path (`DBA-1..8`): `nexus-catdb` now includes the memory-mapped BM25/vector extent pack (`extents.rs`;
  [`DBA-3 study`](../research/dba3-rust-hot-path-benchmark.md): 501.4 us `route1` p50 vs 4,161.4 us SQLite), native
  `dbrt-cnb-tree-v1` inference (`cnb_tree.rs`), partition routing (`routing.rs`), and signed public snapshot archives
  (`/v1/nexus/catdb/snapshot`, `DBA-11`). Since 2026-12-13 archives and snapshot manifests are signed with
  Ed25519 AND ML-DSA-65, both required ([hybrid-signatures](hybrid-signatures.md), `NTI-106`).
- Stored passage text has no read-time integrity check: SQLite `integrity_check` verifies structure and the FTS5
  copy, not the `passage` table's text, so a changed byte there is served (NXDB-34 tamper test, 2026-12-12).
  The SHA-256 column is a duplicate key and is not compared on read. `TODO(security)`: verify `sha256` when a
  passage is read into a context.
- In a partitioned store each partition file weighs words by its own statistics, so scores of different files are only
  roughly comparable, and a file with one or two passages scores close to zero (seen in a test, 2026-12-26). This holds
  for `full` and `blended` alike.
- Short prompts carry little signal (arena: 8-word prompts ~50 % leaf accuracy); the context search still uses the
  prompt's words directly.
- The research cache trusts the caller to store what the link really said; it records the content digest and time,
  not a proof of origin.
- `auto_bound` gives every chat of a bound model the context, also in the desktop's Chat view; a database built from untrusted pages can carry
  injection text. Keep it off for databases filled from the open web, or review them first.
- Documents (`NTI-71`): the route body cap is 4 MiB, so about 3 MiB of document fits through HTTP; use
  `nexus-catdb teach FILE` for bigger files (32 MiB). The helper runs on Linux x86_64 and on Windows; elsewhere, and
  where it is not installed, a document teach answers `503 docconv_unavailable`. The desktop has no file picker yet
  (`NTI-75`). Image-only PDF pages are refused as `document_needs_ocr` (run native OCR first). Tables in PDFs may lose
  structure (`NTI-72`).
- Multi-million-passage cold-NVMe benchmarks (`DBA-13..16`) and full 10k-category hardware stress tests remain PC-open;
  see [`DBA-12 server study`](../research/dba12-server-runtime-study.md) for loopback vs WAN RPC measurements.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `409 {"error":"catdb_disabled"}` | Turn it on: desktop switch or `POST /v1/nexus/catdb/config {"enabled": true}` |
| chat `400 the category database was refused: <code>` | the proxy's wording of the row below, with the same code |
| the text of a bound database is missing in chats | look for `catdb context:` in the runtime's messages: it names a database that cannot be read, or the code of the refusal |
| chat `400 catdb: not_found` | the `nexus_catdb` name has no `<name>.catdb` file; list with `GET /v1/nexus/catdb/list` |
| `bad_category` | use lowercase `a-z 0-9 _ -` segments separated by `/`, at most 6 |
| `no_tokens` | the text has no word of 2+ letters or digits (stop words are ignored) |
| `url_credentials` | the link holds a user name with a password, a token, a key, a session or a signature; remember the page under its plain address |
| `bad_url` | only `http`/`https` links |
| `not_catdb` | the file is a SQLite database of another kind; pick another name |
| context empty | nothing taught shares a word with the prompt; teach more or check the category with `classify` |
| `503 docconv_unavailable` | the `nexus-docconv` helper is not installed next to the runtime and `NEXUS_DOCCONV_BIN` is not an absolute path to it, or this is neither Linux x86_64 nor Windows |
| `unsupported_format` | the `name` extension is not one of pdf, docx, docm, pptx, xlsx, odt, ods, odp, doc, ppt, xls, rtf, epub, csv |
| `bad_document` | `document` is not valid base64 (or is over 32 MiB decoded) |
| `document_not_converted` | the helper refused the file (damaged, encrypted, or not what its extension says) |
| `document_needs_ocr` | the PDF has image-only pages; run OCR first |
| `document_too_large` | over 32 MiB, or the Markdown is over 16 MiB |
| `413` from the route | the JSON body is over 4 MiB; use `nexus-catdb teach FILE` |

## 8. Test evidence

- [`2026-12-26_142346Z_catdb_5e71a77`](../../HistoryTest/runs/2026-12-26_142346Z_catdb_5e71a77/RUN.md) (pass, 358 tests): the routed category as a hint, all routing modes over HTTP, the public snapshot query, and the comparison of the modes on six question sets.

- `HistoryTest/runs/2026-12-22_164448Z_runtime_2b99292` (pass): `catdb_is_opt_in_and_adds_routed_context_to_chats` (tests/convert_dbrt_catdb_http.rs) checks both chat routes: automatic use, the switch off, a named and an unknown database, and a damaged settings file.

- `HistoryTest/runs/2026-12-13_113657Z_pc-findings-3_50531c4` (pass): the desktop counters (categories, passages, links) re-read after teach, Teach a file, remember and forget (PC check 2026-12-13: they stayed at 0).

- `HistoryTest/runs/2026-12-13_101846Z_desktop-pc-fixes_6ae8853` (pass): `catdb_teaches_a_markdown_file_without_any_converter` (tests/nti1_html_json.rs), `plain_text_and_markdown_are_taken_as_they_are`, `runtime_refusal_codes_become_plain_words`.

- [`2026-12-07_230747Z_catdb_b98b2dd`](../../HistoryTest/runs/2026-12-07_230747Z_catdb_b98b2dd/RUN.md): crate tests.
- [`2026-12-07_230759Z_claude-ui_b98b2dd`](../../HistoryTest/runs/2026-12-07_230759Z_claude-ui_b98b2dd/RUN.md): desktop
  window and shell tests, parity fixtures.
- DBA-3 Rust hot-path benchmark: [`2026-12-09_104446Z_dba3-rust-hot-path_bc70582`](../../HistoryTest/runs/2026-12-09_104446Z_dba3-rust-hot-path_bc70582/RUN.md)
  ([report](../research/dba3-rust-hot-path-benchmark.md)).
- DBA-12 server runtime study: [`2026-12-09_105053Z_dba12-server-study_bc70582`](../../HistoryTest/runs/2026-12-09_105053Z_dba12-server-study_bc70582/RUN.md)
  ([report](../research/dba12-server-runtime-study.md)).
- DBA-1..8, 11 `.dbrt` architecture suite: [`2026-12-09_105449Z_dbrt-architecture_bc70582`](../../HistoryTest/runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md) (71 passed, 0 failed).
- Runtime HTTP tests: see the CHANGELOG entry of 2026-12-07 ("Desktop `.dbrt` conversion and category database").
- `NTI-71` documents (2026-12-12): runtime gate `nti71_documents_in_catdb` (a taught DOCX answers and cites
  `report.docx`; refusals: catdb off 409, unknown database 404 before any conversion, unsupported name, bad base64,
  corrupt file, no helper 503) with the crate and route suites, 122/122 pass: [`2026-12-12_150127Z_catdb-docs_a8d93e7`](../../HistoryTest/runs/2026-12-12_150127Z_catdb-docs_a8d93e7/RUN.md). CLI smoke with the real
  helper (`scripts/research/nti71_cli_smoke.sh`), 6/6: [`2026-12-12_150527Z_catdb-docs-cli_a8d93e7`](../../HistoryTest/runs/2026-12-12_150527Z_catdb-docs-cli_a8d93e7/RUN.md).
- NXDB-34 head-to-head with the nexus-database NXDB store on the same 240,942 DBpedia documents and 4,000 questions
  (`examples/nxdb34_catdb.rs`): [`2026-12-12_204915Z_catdb_365a39e`](../../HistoryTest/runs/2026-12-12_204915Z_catdb_365a39e/RUN.md).
  catdb: known-item hit 54.9 %, topical hit 73.4 %, p50 77 / 186 ms, forget 38 ms, 794 MB, 35 min build; a changed
  byte in a stored passage passes `PRAGMA integrity_check` and is served (only the FTS5 copy is checksummed). Full
  comparison and the gaps on both sides: nexus-database `docs/research/nxdb34-vs-catdb.md`.
- PC checks DBC-PC-1..4 in [`qa/single-pc-pass-2026-12.md`](../qa/single-pc-pass-2026-12.md).
