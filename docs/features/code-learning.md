# Code intelligence: learning a repository into the category database

Status: **opt-in first version, 2026-12-16** (NTI-131, the code-intelligence ingest behind the NXDB-50/60
step-3 workstream). Off by default. Code: `crates/nexus-sitelearn/src/code_learn.rs` (engine, tested), wired
behind a command/CLI surface when the runtime exposes it. Builds on [`site-learning.md`](site-learning.md) for
the shared URL/SSRF/scrub/temp rules and on [`catdb-context.md`](catdb-context.md) for the target database.

## 1. Overview

A user can ask NEXUS to learn a code repository - "learn https://github.com/owner/repo" or "learn this folder" -
and NEXUS reads it **once, in a private temp folder**, indexes it into the **nexus-database (NXDB)** as a code
graph (and optionally as a corpus store for retrieval), and can also mirror a compact, provenance-carrying picture
into a `nexus-catdb` category database. Later chats/tools can route to that indexed code: which languages it is
(with percentages, like GitHub's language bar), which symbols it defines, which files exist, and what license it
is under.

The owner asked for these rules, and the code enforces each one:

| Owner rule | How it works |
|---|---|
| Learn by classifying like GitHub does | Every file is bucketed by extension (`rust`, `python`, `js`/`jsx`/`mjs`/`cjs`/`ts`/`tsx`, `go`, `other`); the report shows files, bytes and byte-percent per language, so a repo that is 61% Python / 38% Rust / 1% other reports exactly that. |
| Learn the license and keep it | `LICENSE`/`COPYING`/`*.spdx`/`*.license` are detected from well-known text markers (`MIT`, `Apache-2.0`, `GPL-3.0-only`, `GPL-2.0-only`, `LGPL-2.1-or-later`, `MPL-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unlicense`) or taken from an SPDX sidecar. Unknown license text reports `UNKNOWN` with `low` confidence - it never guesses a license. |
| Learn code snippets with provenance | Each source file is taught as one passage under `<code>/files`, starting with `file:`, `language:`, `commit:`, `license:` and a symbol list (`kind name line..line`), then the first and last 1200 characters of the file. The source label carries the absolute repo root, the file path, and the sha256 of the snippet so lookups are exact and auditable. |
| Prune temp storage after training | The clone lives in a `nexus-codelearn-<label>-<pid>-<ms>` temp directory created `0700` (Unix) with an owner-only ACL (Windows, best-effort). A `TempDirGuard` removes it on success, error, or panic; `clone_and_learn_https` reports whether the temp dir is gone, and `remove_temp_dir` refuses to delete anything outside the system temp dir that does not carry the `nexus-codelearn-` prefix. |
| Determine a binary really ran, not just started and stopped | `really_ran` requires the process to stay alive past the warmup window (default 1500 ms) **and** either exit successfully or produce observable stdout/stderr. A fast error with no output before warmup is not a real run. The run itself uses a fixed argv (no shell), an emptied environment (`env_clear`), a private temp cwd, null stdin, capped output, and a hard timeout that kills the child. |
| Learn from other code platforms, and pull source for reuse later | HTTPS clones only (never `git://`, never credentials in a URL), through `git clone --depth 1 --single-branch`, prompts disabled, `GIT_ASKPASS` empty, no credential helper, bounded time. The same engine later feeds snippet reuse from similarly licensed content, gated by the license the snippet was taught with. |

**This is what it is not yet:** it does not run a binary yet. `run_jailed` is implemented with the fixed-argv,
`env_clear`, temp-cwd, null-stdin, capped-output, timeout and absolute-program-path controls, but OS-level
confinement (Unix rlimits/pre-exec, Windows Job Object/AppContainer) lives in `nexus-runtime` and must be
layered in by the runtime wrapper before untrusted binaries are run; grandchildren are not killed by this
helper on all platforms. The "really ran" gate is implemented and tested; the hardened spawn is the remaining
step (see 7).

## 2. How it works

```mermaid
flowchart LR
  U["learn request\n(URL/folder, store paths, category)"] --> V{validate}
  V -->|not https / has credentials / bad URL| R[refused: fixed code]
  V -->|ok| T[temp dir 0700 + guard]
  T --> C[git clone --depth 1 --single-branch\nprompts disabled, bounded time]
  C --> S[collect files\nregular files only, no symlinks, caps]
  S --> L[language classification\nbytes/percent]
  S --> Y[license detection\nallow-list markers]
  S --> X[symbol scan\nnexus-codescan]
  X --> NX[(NXDB primary:\ncode graph CodeGraph\n+ optional corpus .nxdb store)]
  X --> DB[(catdb mirror, optional:\n<category>/summary, /license, /files\nwith source labels)]
  S --> Z[remove temp dir\non every exit path]
  Z --> R2[report: counts, languages, license, nxdb stats, temp_removed]
```

Parts:

| Part | File | Role |
|---|---|---|
| Ingest | `crates/nexus-sitelearn/src/code_learn.rs` | `learn_repo` (folder in), `clone_and_learn_https` (URL in), `clone_repo_https`, `make_temp_dir`/`TempDirGuard`, `detect_license`, `collect_repo_files`, `classify_languages`, `scan_symbols`, `really_ran`, `run_jailed`, `sanitize_for_store`, `build_nxdb_corpus`, `sanitize_topic`, `teach_mirror`, `resolve_nxdb_graph_path` |
| Scanner | `crates/nexus-codescan` | Language detection and symbol extraction; the same scanner the EMB-3 code graph and `nexus pack` use, so a repo learns exactly what the code graph indexes |
| NXDB primary store | `crates/nexus-nxdb` (re-export of owner repo `nexus-database/crates/nxdb`) | `body_code::CodeGraph` (keyed-block, SHA-256 guarded, outline/find/read by symbol) and optional `store::build/open/query` corpus store (sketch-routed, `topics`/`shard` corpus format) |
| Catdb mirror (optional) | `crates/nexus-catdb` | `CatDb::open` / `teach` / `stats` / `passage_text`; dedups by `(node, sha256)`, caps text at 256 KiB and source at 2048 characters, errors are fixed codes |
| Reuse | NXDB store queries / catdb | Later prompts route to a category and only those passages go to the model; the NXDB corpus store answers through its own router (sketch+topic), the catdb mirror through its existing lookup surface |

Repo classification rules (matching GitHub's approach closely enough for the dashboard):

- Extension buckets: `.rs` → rust, `.py` → python, `.js/.jsx/.mjs/.cjs/.ts/.tsx` → js, `.go` → go, everything else → other.
- Percentages use bytes (what GitHub uses), rounded to two decimals, and sum to 100% for non-empty input.
- `files_seen` counts regular files that passed the per-file size cap (empty files and files over 512 KiB are skipped, as are files that would exceed the 64 MiB total or 20,000-file cap - caps stop early and the report reflects what was read).

License detection rules (allow-list, fail closed):

- `.spdx` / `.license` sidecars: the first line's compact token (letters, digits, `+`, `-`, `.`, ≤ 64 chars) is the SPDX id, confidence `medium`.
- License-named files (`LICENSE`, `LICENSE.txt`, `LICENSE.md`, `LICENCE*`, `COPYING`, `COPYING.txt`): a marker chain. MIT requires both "permission is hereby granted, free of charge" **and** "without restriction". Apache-2.0 requires "apache license" + "version 2.0". GPL-3.0 requires "gnu general public license" + "version 3". GPL-2.0 requires "gnu general public license" + "version 2" (`medium`, because the check is weaker). LGPL-2.1-or-lower, MPL-2.0, BSD-2/3-Clause, ISC and Unlicense have their own markers. If nothing matches, the file is still reported as `UNKNOWN` / `low` (never `None`), so a missing license is visible rather than silent.
- Detection scans well-known files first and stops at the first strong signal; a repo with a `LICENSE` and an odd `COPYING` reports the first strong one.

Symbol scan rules:

- Files are scanned with `nexus_codescan::Lang::from_path` + `scan`; only `rust`, `python`, `js` and `go` are scanned (the scanner's own language set).
- At most 500 symbols per file and 500 in the report per file excerpt list (40 per file in the passage); the report's `symbols` total is the full scanned count, so a large repo is not silently truncated.
- Non-UTF-8 files are skipped (never treated as text, never executed); binary-only repos report `looks_like_source == false`.

What is stored and where (NXDB primary + optional catdb mirror):

| Store | What | How |
|---|---|---|
| NXDB code graph (`CodeGraph`, `nxdb::body_code`) | Files, symbols, references and readable symbol text for the repo root | `CodeGraph::open(root, Some(graph_path))` + `index()`; answers `outline`/`find`/`refs`/`read` by keyed blocks (lazy v2). The graph path is caller-supplied or a sibling `<catname>-<category>.nxdbgraph` next to the catdb path. |
| NXDB corpus store (`nxdb::store`, optional) | Per-language code passages (one per indexed file) plus a summary document, for sketch/topic-routed retrieval | `build_nxdb_corpus` writes JSONL lines `{id, topic:"<base>/<lang>", shard:"<topic>/s000000", text}` with a `<base>/summary` topic when needed (router requires ≥2 topics), then `store::build` (sketch bits 4). Topics are sanitized to the router allow-list `[A-Za-z0-9_/]`. |
| catdb mirror (optional, `Store::Both`/`Store::Catdb`) | `<code>/summary`, `<code>/license`, `<code>/files` passages with source labels | Same redacted/snippet passages as before; `teach_mirror` counts taught vs existing and turns catdb errors into warnings when NXDB is primary. |

Before anything is stored, text goes through `sanitize_for_store`: `scrub()` redacts secret-shaped strings to
`[redacted:<kind>]`, then control characters except `\n`/`\t`/`\r` are dropped. Paths, hashes and counts are
kept; file contents never go into error messages or logs.

## 3. How it is secure

Threat model: a repository URL, its file contents, its license text, and a binary's output are all attacker
influenced. An attacker could try SSRF, credential theft, command injection, path traversal, archive bombs
(here: giant or enormous file counts), secrets in the store, and "binary that prints a banner and dies".

Controls (each with the standard it meets):

- **SSRF / URL validation (CWE-918, OWASP API8):** `clone_repo_https` accepts only `https://` URLs, rejects any
  `@` in the URL (no userinfo credentials), rejects control/space/CR/LF characters, and runs git with prompts,
  askpass and credential helpers disabled. Host/DNS checks (internal addresses, redirects out of scope) are the
  caller's via `sitelearn::scope`/`net` (`resolve_checked`), as in site learning. `clone_repo_https` itself
  refuses non-https before spawning anything.
- **Command injection (CWE-78, CWE-88):** no shell is used anywhere. `git clone` is a fixed argv (`clone`,
  `--depth 1`, `--no-tags`, `--single-branch`, `--`, url, dest). A `SECURITY:` marker sits on the argv and on
  `env_clear`. Child argv is a slice of `&OsStr`, never string-interpolated.
- **Path traversal and symlinks (CWE-22/CWE-59):** `collect_repo_files` uses `symlink_metadata` and skips every
  symlink; it never follows a link out of the clone root. The reported path is a `strip_prefix` result that
  `safe_rel_path` accepts only when every component is `Component::Normal` (no `..`, no absolute). `remove_temp_dir`
  requires the path to be under the system temp dir and to start with `nexus-codelearn-`.
- **Resource exhaustion (CWE-400/CWE-770):** caps: 20,000 files, 512 KiB per file, 64 MiB total, 2,000 snippet
  files, 500 symbols per file, 64 KiB of output per pipe, 300 s clone, bounded poll loop with kill on timeout.
  `collect_repo_files` returns early on caps; `read_capped` drains the rest of a capped pipe so a chatty child
  cannot block.
- **Secrets (CWE-200/CWE-532/CWE-312):** `sanitize_for_store` runs every stored passage through `scrub` (the
  same redaction as site learning) before the DB write; the child runs with `env_clear`, so it cannot read
  inherited secrets; no secret is written into an error code or a log line (errors carry only fixed codes
  and bounded file names).
- **Least privilege (CWE-250/CWE-732):** temp dirs are `0700` (Unix) and owner-ACL restricted (Windows via the
  existing `winacl::restrict_dir_to_owner`); the child gets a temp cwd, null stdin, `env_clear`; no work runs as
  root, and no capability is gained.
- **Fail closed (CWE-636/CWE-400):** unknown license is reported, not guessed; a non-https or credentialed URL
  is refused; `run_jailed` requires an absolute regular-file program; temp removal is scoped and best-effort
  with the guard on every path. A refused ingest returns a fixed `SiteLearnError` code (`io`, `fetch_failed`,
  `timeout`, `bad_url`, `url_credentials`, `catdb`, `no_tokens` handling, etc.) with no internals.
- **Audit (NIST AU-3/AU-9):** every passage carries a source label with repo root, path and sha256; the report
  records counts, bytes, license, commit and `temp_dir_removed`. The catdb is opened with its existing
  owner-only permissions and `trusted_schema=OFF` (unchanged).
- **Limits accepted:** the summary and license passages are not redacted with repo paths only - the summary
  includes the absolute clone root path, which contains the temp dir name (random, not a secret); the clone
  root is removed afterward. The ingest does not read `.git` internals (only working-tree files; hidden
  directories are skipped) and does not run repository build scripts.

## 4. How to use it

Engine API (from Rust):

```rust
use nexus_sitelearn::code_learn::{clone_and_learn_https, learn_repo, Store, CodeIngestReport};
use std::path::Path;

// A repo URL: clone to a private temp dir, learn, remove the temp dir.
// Default store = Store::Both: NXDB primary, catdb mirror when a catdb path is given.
let report = clone_and_learn_https(
    "https://github.com/owner/repo.git",
    Path::new("/path/to/catdb.db"),
    "code/github-owner-repo",
    None, // commit, when known
)?;
println!("{:#?}", report);

// Or an existing folder (no clone; the caller owns cleanup).
let report2 = learn_repo(
    Path::new("/path/to/checkout"),
    Some(Path::new("/path/to/catdb.db")),
    "code/local",
    None,
)?;

// NXDB-only (no catdb mirror): pass Store::Nxdb with a graph path.
let report3 = learn_repo_stores(
    Path::new("/path/to/checkout"),
    None,          // no catdb path
    "code/nxdb-only",
    None,
    &Store::Nxdb,
    Some(Path::new("/path/to/codegraph.nxdbgraph")),
    None,          // no corpus store
)?;

// Or NXDB primary + an .nxdb corpus store (sketch-routed queries).
let report4 = learn_repo_stores(
    Path::new("/path/to/checkout"),
    Some(Path::new("/path/to/catdb.db")),
    "code/corpus",
    None,
    &Store::Both,
    Some(Path::new("/path/to/codegraph.nxdbgraph")),
    Some(Path::new("/path/to/corpus.nxdb")),
)?;
```

`learn_repo` (and `clone_and_learn_https`) use `Store::Both`: NXDB is indexed as the primary store, and the
catdb routing mirror is written when the optional catdb path is provided. `Store::Nxdb` writes only the NXDB
graph (and a corpus store when one is requested); a catdb path is not required. `Store::Catdb` keeps the
legacy catdb-only behavior. Default graph path is a sibling of the catdb path when a catdb path is given;
otherwise a temp graph is used (non-durable) under `Store::Both` with a warning.

CLI: this engine has no command of its own yet; it is exported from `nexus_sitelearn` and is the same surface the
runtime will expose. (The separate crate `nexus-codeingest` has one: it learns a folder or a public repository into
its own search database, see [commands/nexus-codeingest.md](../commands/nexus-codeingest.md).) When wired, the expected arguments are `learn <url-or-folder> --nxdb-graph <path>
--category <code> [--catdb <path>] [--corpus <path>] [--store nxdb|catdb|both] [--commit <sha>]`, JSON report
on stdout, exit 0 on success and a fixed code on refusal. A dedicated CLI/MCP command is the remaining
integration step (7).

The report fields: `source`, `category`, `commit`, `license` (or null), `languages` (name/files/bytes/percent),
`files_seen`, `files_indexed`, `files_taught`, `symbols`, `passages_taught`, `passages_skipped_existing`,
`bytes_read`, `temp_dir_removed`, `nxdb_files`, `nxdb_symbols`, `nxdb_refs` (NXDB graph index counts; 0 when
NXDB not selected), `nxdb_docs` (documents written into the optional .nxdb corpus store, or 0 when none), and
`warnings` (per-file catdb errors; `no_tokens` is skipped silently).

## 5. Dependencies

- `nexus-nxdb` (workspace path dep, re-export of `D:\Github\nexus-database\crates\nxdb`): the authoritative
  NXDB code graph (`body_code::CodeGraph`) and corpus store (`store::build/open/query`). Why: owner direction
  requires code learning to use the nexus-database, not just catdb; the graph gives symbol-level answers with
  chunk/Merkle/SHA-256 verification and keyed-block reads.
- `nexus-codescan` (workspace path dep, added for NTI-131): language detection and symbol scanning. Why: the
  same scanner already indexes the EMB-3 code graph and backs `nexus pack`, so a repo learns exactly what the
  code graph indexes; no new third-party scanner and no tree-sitter (see the NTI-16 decision in the
  NATIVE-TOOLS-INTEGRATION-PLAN and `docs/research/emb16-treesitter-study.md`).
- `nexus-catdb` (workspace path dep, already a dependency of `nexus-sitelearn` for site learning): optional
  routing mirror (`open`, `teach`, caps, provenance labels). Not the primary code-intelligence store.
- `serde`/`sha2`/`hex` (workspace, already present or path-only): report serialization and content hashing.
- No new third-party crates. Pinned versions come from the workspace lockfile; a live `cargo audit` check has
  not been run for this change (see 7 and the Security Notes in the commit message).

## 6. Limitations & known risks

- **No hardened OS spawn yet:** `run_jailed` applies the application controls (fixed argv, `env_clear`, temp cwd,
  null stdin, capped output, timeout, absolute program) but not OS confinement or child-tree killing. Running
  untrusted binaries must go through `nexus-runtime`'s hardened runner (AppContainer/Job Object on Windows,
  rlimits/pre-exec on Linux) until this is wired; the gate is implemented and tested, the hardened spawn is not.
- **License detection is heuristic:** marker text can be fooled (a copied MIT header in an Apache repo, a
  `LICENSE` that is actually a notice). It is reported with a confidence and never used to grant reuse rights
  automatically; reuse from similar-license content (a later feature) must re-check the license of every snippet.
- **Only `rust`/`python`/`js`/`go` symbols** are extracted (the scanner's set); other languages are counted for
  the language bar but not symbol-indexed.
- **Binary and non-UTF-8 files are skipped**, never executed or stored as text.
- **Caps are coarse:** a huge repo is indexed to the cap and the report says so via `files_seen` vs
  `files_taught` and warnings; it does not shard or resume.
- **No provenance across clones:** the summary source label uses the absolute clone root, so the same repo
  cloned twice produces different passage hashes/dedup keys. Re-ingest of an existing folder is deduped by
  content, but a fresh clone re-teaches. A stable repo id (e.g. host/path/commit) is the follow-up.
- **No `.git` history:** clone is `--depth 1`; only the working tree is learned. History/blame learning is out
  of scope for this version.

## 7. Troubleshooting

- **`bad_url`** - the URL is not `https://`, contains credentials (`user@`/`user:pass@`), or has control/space
  characters. Use a plain https URL without a username.
- **`url_credentials`** - the URL embeds credentials. Remove them; let the environment/credential helper provide
  access if it is allowed by the caller's scope, or use a token-free public URL.
- **`timeout`** - the clone exceeded 300 s (`MAX_CLONE_SECS`) or the run exceeded its timeout; check the network
  and retry, or lower the clone size. A timeout kills the child and removes the temp dir.
- **`io`** - temp dir creation, git spawn, or a read failed; the temp dir is still removed by the guard.
- **`fetch_failed`** - git exited non-zero (bad repo, network, auth denied for a private repo without credentials).
  Private repos are not supported by this path unless the caller supplies a credential-free URL and the
  environment allows git access; the code does not embed tokens.
- **`no_tokens`** - a taught passage had no indexable tokens (empty/whitespace); it is skipped silently and does
  not fail the ingest.
- **`catdb`** - the database could not be opened (permissions, corrupt file). Fix the path/permissions and retry.
- **Temp dir left behind** - should not happen: the guard removes it on every path. If it does (e.g. a hard
  kill -9), remove `nexus-codelearn-*` entries under the system temp dir; `remove_temp_dir` refuses to touch
  anything outside the temp dir or without the prefix.
- **`really_ran` false** - the binary exited before the 1500 ms warmup or produced no output; it did not "really
  run" by the definition used here (a startup banner that dies is not enough).

Test evidence: `HistoryTest/runs/2026-12-16_<run>_nexus-sitelearn-codelearn` for the unit suite
(`cargo test -p nexus-sitelearn --lib code_learn`: 8 passed / 0 failed) and the full `nexus-sitelearn` lib suite
(46 passed / 0 failed); the end-to-end clone/learn/temp-removal run and the jailed-run gate are the next
evidence to archive once the runtime wiring lands.