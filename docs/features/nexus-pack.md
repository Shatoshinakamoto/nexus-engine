# `nexus pack`: one project folder packed into one model-ready file

Plan row: `NTI-5` (done 2026-12-12), follow-ups `NTI-73` (exact token counts, section 9) and `NTI-74` in
[`roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) (section 5.2). Command
reference: [`commands/nexus.md`](../commands/nexus.md#nexus-pack-nti-5). Idea from Repomix (MIT); no Repomix code is
used.

## 1. Overview

A model answers questions about a code base best when it can read the whole of it at once. `nexus pack` walks one
project folder and writes a single Markdown (default) or XML file that a model can take in one go:

- a file list with a token count per file and per pack: an estimate, or exact for one model with `--tokenizer`,
- a "left out" list that names every file not packed and why (secret-looking, binary, too large, link, over the
  token budget, an earlier pack),
- then the text of every packed file, each in its own block.

It reads `.gitignore` files (nested ones too) and a `repomix.config.json` when the folder has one, takes include and
exclude globs, can shrink code files to their declarations (`--signatures`), and can fit a token budget by dropping
the lowest-value files first (`--max-tokens`). The same tree always gives the same bytes.

Before this, NEXUS had no way to hand a model a whole repository; people used Repomix (Node.js) by hand, which
leaves most kinds of secret in the output (section 8).

## 2. How it works

```mermaid
flowchart LR
  F[project folder] -->|1 walk: sorted, no links, no .git| W[names + sizes]
  G[.gitignore files, repomix.config.json, --include/--exclude] --> W
  W -->|2 filter: secret-looking names never read, too-large| C[candidates]
  C -->|3 read by value: source first, then docs/tests, lock/fixtures/vendor/HistoryTest last; 64 MiB cap| T[texts]
  T -->|4 drop binary / non-UTF-8 / earlier packs| T2[texts]
  T2 -->|5 redact: private keys, secret-named values, env lines, tokens, e-mails, home user names, private IPs| R[clean text]
  R -->|6 optional signatures, token estimate| P[Pack]
  P -->|7 optional budget: drop tier 0, then 1, biggest first| P2[Pack]
  P2 -->|8 render Markdown or XML, SHA-256 over path+content| O[stdout or a NEW file]
```

Code: `claude-rust/core/src/pack.rs` (`PackOptions`, `collect`, `render`) and `pack_cmd` in
`claude-rust/core/src/bin/nexus.rs`.

- **Ignore rules.** gitignore syntax: `*`, `**`, `?`, `[a-c]`/`[!a-c]`, leading `/` (anchored), trailing `/`
  (folders only), `!` (re-include), `\` escapes; the last matching rule wins; a nested `.gitignore` applies only
  under its own folder. The person's `--exclude` patterns are kept apart and always win: a repository's `!pattern`
  cannot bring back a file the person excluded.
- **Value tiers** (used by the budget and by the 64 MiB total cap): tier 0 = lock files, `*.min.*`, `fixtures/`,
  `testdata/`, `__snapshots__/`, `vendor/`, `third_party/`, `HistoryTest/`; tier 1 = `docs/`, `doc/`, `tests/`,
  `test/`, `examples/`, `*.md`, `*.txt`, `*.rst`; tier 2 = everything else (source). Tier 0 goes first, then tier 1;
  within a tier the biggest file goes first.
- **Signatures mode** (since `NTI-74`, 2026-12-12) uses the EMB-3 code graph's scanner (crate `nexus-codescan`, shared
  with `nexus-embodb`): strings and comments are blanked first, then every declaration (functions, methods, types,
  traits, impls, modules, classes, consts, macros) keeps its doc comments/attributes and its **whole header**, also
  when it spans several lines (parameters, return type, `where` clause), with the body replaced by `{ ... }` and a
  Rust const/static value by `= ...;`; import lines stay. Rust, Python, JavaScript/TypeScript and Go; other files
  are packed whole. Measured against a real Rust parser (syn 2) on all 1,314 `.rs` files of nexus-engine: 37,462 of
  37,462 item headers kept (100%), against 94.6% for the old line heuristic (multi-line functions lost their
  parameters), and the output is 6% smaller.
- **Token counts** are an estimate by default: 4 characters per token. Measured with Repomix's tokenizer (o200k):
  3.75 characters per token on `crates/nexus-runtime` (estimate 6% low) and 3.38 on the whole nexus-engine tree (16%
  low, many hashes and numbers). With `--tokenizer MODEL` the counts are exact for that model: the NEXUS runtime
  counts every packed file with the model's own tokenizer (`NTI-73`, section 9), and the budget uses those counts.
- **Reproducible.** No time stamps; the walk is sorted; files are listed by path; the header carries the SHA-256 of
  every packed `path NUL content NUL` in order.

## 3. How it is secure

Threat model: the folder's file names and contents are untrusted. They may hold secrets the person did not mean to
share, terminal escape sequences, Markdown or XML that tries to close its own block, prompt-injection text aimed at
the model that reads the pack, huge files, deep folders, links to files outside the folder, and pathological
`.gitignore` files. The pack is usually pasted into a model or a cloud service, so a leak is a disclosure.

| Control | Standard |
|---|---|
| Secret-looking files (`.env*`, `id_rsa*`, `id_ed25519*`, `id_ecdsa*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `.npmrc`, `.netrc`, `.pypirc`) are never opened; they are listed as left out | CWE-200, CWE-538, NIST SC-28 |
| Every packed file is redacted: private-key blocks; quoted values of names that contain a secret word (`DB_PASSWORD = "..."`, `"apiKey": "..."`, `clientSecret: '...'`); env-style lines (`export STRIPE_SECRET_KEY=...`); known token prefixes (`sk-`, `hf_`, `ghp_`, `xox?-`, `AKIA`); `key=value` secrets; e-mail addresses; home-folder user names; private IPv4. Counts are shown per file | CWE-798, CWE-312, CWE-532, NIST AU-9 |
| Links are never followed (lstat only); `.git` is never entered; non-UTF-8 names are skipped | CWE-59, CWE-22 |
| Control characters other than tab and newline are removed (no terminal escapes in the output) | CWE-150 |
| Markdown fences are longer than any backtick run in the file; table cells escape `|`, backticks and newlines; XML content is in CDATA with `]]>` split, attributes escaped | CWE-116, CWE-91 |
| The header tells the reading model that file content is data, not instructions | OWASP LLM01 (prompt injection) |
| Caps: 200,000 entries walked, depth 64, 256 KiB per file by default (at most 4 MiB), 64 MiB total, 4,096 patterns of at most 512 characters, 256 KiB rule files; globs compile to the `regex` crate (linear time) | CWE-400, CWE-1333 |
| `-o` creates a new file only (`create_new`: never overwrites, truncates or follows an existing name), mode 0600 on Unix | CWE-59, CWE-367, CWE-276 |
| Error messages name no absolute path and carry no OS error text; the pack header shows only the folder's last name | CWE-209, CWE-200 |
| Numbers are range-checked (`--max-tokens` 1..100,000,000, `--max-file-kb` 1..4096) | CWE-20 |
| `--tokenizer`: the runtime endpoint must be https, or http on 127.0.0.1/localhost/::1 only (proxy bypassed for loopback); the model name is letters, digits, `.`, `_`, `-` (at most 128); the key comes only from `NEXUS_API_KEY`, never a flag; answers are capped at 1 MiB and only the HTTP status is shown on an error; a failed count fails the pack (no silent estimate) | CWE-319, CWE-918, CWE-20, CWE-214, CWE-209, CWE-400 |

Redaction is best effort: a secret with no recognisable name or shape (a bare random string in a comment) is not
found. Read the pack before you share it, and keep real secrets out of repositories (gitleaks pre-commit).

## 4. How to use it

```sh
# Whole project to stdout (Markdown), summary on stderr.
nexus pack > pack.md
# A folder, XML, to a new file.
nexus pack ~/src/app --format xml -o app-pack.xml
# Only Rust sources, shrunk to signatures, at most about 100,000 tokens.
nexus pack . --include "**/*.rs" --signatures --max-tokens 100000 -o rust-api.md
# Leave generated code and a big data folder out; do not read repomix.config.json.
nexus pack . --exclude "**/*.gen.rs" --exclude data/ --no-config -o pack.md
```

The summary line on stderr looks like
`nexus pack: 556 files, about 3346537 tokens, 26 left out, 131 redactions, sha256 176a3d5c...`. Every flag is listed
in [`commands/nexus.md`](../commands/nexus.md#nexus-pack-nti-5) and in `nexus pack --help`.

A `repomix.config.json` in the folder is read first (`include`, `ignore.customPatterns`, `ignore.useGitignore`,
`output.style`, `output.compress`); flags on the command line win over it.

**NEXUS Desktop (`NTI-74`).** Develop › Docs & summaries › **Pack for a model**: pick an attached folder, switch
"Signatures only" and/or "XML", press **Pack**; then **Copy** or **Save…**. **Save…** opens the system "Save as"
dialog with `<folder>-pack.md` (or `.xml`) as the name; you choose where it goes, the system asks before replacing a
file, and the app core packs again and writes those bytes there (`workspace.pack` with `save: true`; the page never
names a path). Before PC check `NTI-PC-7` (2026-12-13) it was a browser download that landed in Downloads with a
notice titled "Settings saved". The app core runs the same function as
`nexus pack FOLDER [--signatures] [--format xml]` (`pack::pack_folder`, bridge method `workspace.pack`), so the
window's file has exactly the command line's bytes (tested for Markdown/XML, whole/signatures). Only folders you
attached can be packed; Activity records the folder name and counts, never the text.

## 5. Dependencies

No new crates. `regex` (already a direct dependency of `claude-rust-core`), `serde_json`, `sha2` (through
`crate::audit`), the redaction rules and `agent_cli::is_secret_path`. Since 2026-12-12 (`NTI-84`) the redaction
rules live, unchanged, in the shared workspace crate `crates/nexus-redact` (regex only), so the nexus-catdb transcript
importer redacts exactly like a pack; `redact.rs` and `pack.rs` re-export it. Repomix 1.19.0 (MIT, npm) was used
only as a comparison tool in a throwaway folder (`--ignore-scripts`); nothing from it ships. CVE check: no
dependency changed, so `Cargo.lock` is unchanged (2026-12-12).

## 6. Limitations and known risks

- Without `--tokenizer`, token counts are estimates (6-16% low against o200k). With it they are exact for the named
  model, but another model's tokenizer can give different numbers: count with the model that will read the pack.
- `--tokenizer` sends the packed (already redacted) text to the runtime. Keep the runtime on this computer, or use
  https to one you trust.
- Signatures mode is measured on Rust only (100% vs syn 2); Python, JavaScript/TypeScript and Go use the same
  scanner as the code graph but have no parser oracle yet. Items the scanner does not know (for example Rust
  `extern` blocks, JS object-literal methods) are left out of the signature form.
- Redaction is pattern based (section 3). Files whose name looks harmless but which hold secrets in an unusual
  shape are packed with those secrets.
- The pack holds the project's text; anyone you give it to can read it. Files are written owner-only on Unix; on
  Windows they inherit the folder's permissions.
- The Develop tab's Pack button returns at most 8 MiB of text (bigger packs: the command line with `--include`,
  `--max-tokens` or `-o FILE`), and offers only the signatures and XML switches.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `the output file already exists; pick a new name` | `-o` never overwrites. Remove the old file yourself or use a new name. |
| `the folder has more than 200000 entries` | Pack a sub-folder, or exclude big generated folders (`--exclude target/`). |
| `exclude pattern "..." is empty or invalid` | The glob compiled to nothing (for example only `/`). |
| `repomix.config.json is not valid JSON` | Fix the file, or skip it with `--no-config`. |
| A file you expected is missing | Look for it in the "Left out" table; check `.gitignore` and your `--include` globs. |
| `total size cap reached` in the left-out list | More than 64 MiB of text: add `--include` globs, `--exclude` folders or `--max-tokens`. |

## 8. Test evidence

- `HistoryTest/runs/2026-12-13_101846Z_desktop-pc-fixes_6ae8853` (pass): `workspace_pack_returns_the_command_line_bytes_for_attached_folders_only` now also checks "Save as": cancel writes nothing, a chosen path gets the same bytes, suggested names `proj-pack.md` / `.xml`; `pack_file_stems_are_plain_file_names`.

- Unit tests (9, `claude-rust/core/src/pack.rs`): gitignore semantics, planted secrets (including prefixed names
  and env lines) and over-redaction guards, reproducibility and skipped links/binaries/big files, budget order,
  total-cap order, signatures mode, block break-out (Markdown fence, XML CDATA, escape characters), the person's
  excludes over a repository `!pattern`, earlier packs, Repomix config and pattern caps.
- Comparison with Repomix 1.19.0 (`scripts/research/nti5_pack_compare.py`, 2026-12-12), fixture with 11 planted
  fake secrets: NEXUS leaked 0, Repomix leaked 8 (AWS key, `sk-` key, password, private-key body, e-mail, home path,
  private IP, SSH key file); Repomix also passed an escape character through and has no data-not-instructions
  notice. Both were byte-identical over two runs. On `crates/nexus-runtime` both packed about the same files
  (556 vs 558) in about the same time (0.2–1.5 s).
- Whole nexus-engine tree: both tools give the same bytes twice. NEXUS packs 3,776 files (69 MB) in 3-5 s because
  its 64 MiB total cap leaves out the lowest-value files first (most of `HistoryTest/`); Repomix packs 16,847 files
  (157 MB) in 9-13 s. The 4-characters estimate is 16% low on this tree (hashes and numbers), 6% low on
  `crates/nexus-runtime`.

| Run | What it shows | Verdict |
|---|---|---|
| `HistoryTest/runs/2026-12-12_142429Z_claude-rust_8dc80f2` | claude-rust-core lib 382/382, including the 9 `pack::tests` | pass |
| `HistoryTest/runs/2026-12-12_142515Z_nexus-pack_8dc80f2` | Plan gate on the whole nexus-engine tree + planted secrets, vs Repomix 1.19.0 (with a binary provenance note) | pass |
| `HistoryTest/runs/2026-12-12_142801Z_nexus-pack_8dc80f2` | Same on `crates/nexus-runtime` (like-for-like file set); rebuilt binary, same fixture SHA-256 | pass |
| `HistoryTest/runs/2026-12-12_142816Z_docs_8dc80f2` | Master roadmap check (5 unit tests + the check) after linking the NTI pages | pass |
| `HistoryTest/runs/2026-12-12_202921Z_nexus-pack_c8b35af` | NTI-73: `pack::tests` 23/23 (3 new), runtime `token_count` + `api_surface` 10/10, HTTP test `nti73_token_count` 1/1 | pass |
| `HistoryTest/runs/2026-12-12_203534Z_nexus-pack_c8b35af` | NTI-73 gate, first try: two pack folders named `research` collided in the report (note in the run); superseded | pass (superseded) |
| `HistoryTest/runs/2026-12-12_203612Z_nexus-pack_da37df9` | NTI-73 gate: 3 of 3 models, 16/16 probes each, 0 pack mismatches on 79 unchanged files per model (section 9) | pass |
| `HistoryTest/runs/2026-12-12_221906Z_pack_1129b9a` | NTI-74 gate: signature recall vs syn 2 on 1,314 `.rs` files: code-graph scanner 37,462/37,462 (100%), old heuristic 35,443 (94.6%); output 6.85 MB vs 7.30 MB | pass |
| `HistoryTest/runs/2026-12-12_221921Z_pack_1129b9a` | NTI-74 tests: nexus-codescan 3, nexus-embodb all (code graph after the move), claude-rust-core lib 439 + parity 13 + window-vs-CLI 2, claude-ui 482 | pass |

## 9. Exact token counts (`NTI-73`)

`--tokenizer MODEL` asks the NEXUS runtime to count every packed file with MODEL's own tokenizer, so the per-file
counts, the header total and the `--max-tokens` budget are exact for the model that will read the pack.

```mermaid
flowchart LR
  P[packed files, redacted] -->|pieces of at most 1 MiB, cut after a newline; 512 per request| R["POST /v1/nexus/tokens/count (runtime)"]
  R -->|counts, summed per file| B[budget + header + table]
```

- **Runtime route** `POST /v1/nexus/tokens/count` (`crates/nexus-runtime/src/token_count.rs`): body
  `{"model": NAME, "texts": [...], "add_special": false}`, at most 4,096 texts and the 4 MiB route body limit; answer
  `{"model", "counts", "total", "add_special", "tokenizer"}`. It loads the model like `/v1/completions` does and only
  tokenizes: nothing is generated, stored or logged. With `add_special: true` a count equals the
  `usage.prompt_tokens` that `/v1/completions` reports for the same prompt. The default (`false`) counts the text's
  own tokens, which is what adding a file to a larger prompt costs.
- **Pack side** (`claude-rust/core/src/pack.rs`: `TokenCounter`, `runtime_counter`): the count replaces the estimate
  before the budget step. A file larger than 1 MiB is counted in pieces cut after a newline (a piece boundary can
  differ by a token or two from counting the whole file at once; files under 1 MiB are counted whole). The Markdown
  header says "N tokens (exact, tokenizer of MODEL)", the table column is `Tokens`, and XML carries
  `tokens="N" tokenizer="MODEL"` instead of `tokens_estimate`.
- **Failure is loud.** A refused, missing or malformed count stops the pack with exit 2. It never falls back to the
  estimate without saying so.

**Security.** The endpoint must be https, or http on 127.0.0.1/localhost/::1 (proxy bypassed for loopback), so
packed text never crosses a network in clear (CWE-319, CWE-918). The model name is checked on both sides (letters,
digits, `.`, `_`, `-`; the runtime's `validate_model_name` refuses separators and `..`; CWE-22). The key comes only
from `NEXUS_API_KEY` (never a flag, so it stays out of process lists; CWE-214) and is never printed. Answers are
capped at 1 MiB, and only the HTTP status is shown on an error (CWE-400, CWE-209). The route refuses unknown fields
and empty or oversized text lists before any model load (CWE-20, CWE-400), and tokenizes on the blocking pool. It is
an inference-class route like `/v1/completions` (not a management route) and has no content gate because it
produces no model output.

**Gate (plan: counts match the runtime's prompt token count on 3 models): met.** Run
`HistoryTest/runs/2026-12-12_203612Z_nexus-pack_da37df9`, script `scripts/research/nti73_token_gate.py`:

| Model (tokenizer) | Probes: route = `/v1/completions` prompt tokens | Batched = single | Pack files checked, mismatches | Estimate error on the 3 folders (total) |
|---|---|---|---|---|
| Qwen2.5-1.5B-Instruct Q4_K_M (Qwen2 BPE, 151k) | 16/16 | yes | 79, 0 | 3%, 19%, 13% low |
| SmolLM2-135M-Instruct Q8_0 (GPT-2 style BPE, 49k) | 16/16 | yes | 79, 0 | 19%, 25%, 25% low |
| stories15M Q8_0 (Llama SentencePiece, 32k) | 16/16 | yes | 79, 0 | 24%, 29%, 30% low |

The probes cover prose, code, JSON, a Markdown table, numbers, whitespace runs, accented Latin, CJK, Arabic, emoji,
a URL and HTML. The pack folders are `crates/nexus-sitelearn` (Rust), `docs/research` (Markdown) and
`scripts/research` (Python and shell); files the pack changed (redactions) are left out of the per-file comparison
because their bytes differ from the file on disk. The 4-characters estimate was low on every folder and model, by
up to 46% on single files: smaller vocabularies need more tokens. Pack with `--tokenizer` when a budget matters.

