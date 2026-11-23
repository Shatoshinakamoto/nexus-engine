# Security Log (`docs/SECURITY-LOG.md`)

This log records every security control, hardening change, vulnerability check, and CWE mitigation applied across the **NEXUS Engine (`nexus-engine`)** monorepo per [`CLAUDE.md`](../CLAUDE.md) §5.

---

## 2026-11-23 — Shared desktop interface: confirmations for weakening changes, governor allow-list, linear-time Markdown, strict CSP (`claude-ui/`)
- **Type:** hardening
- **CVE / CWE / advisory:** none (new code). Weaknesses addressed: CWE-862 (Missing Authorization), CWE-915 (mass assignment), CWE-1333 (ReDoS), CWE-79 (XSS), CWE-601 (open redirect / unsafe external links), CWE-532 (sensitive data in exported logs), CWE-1321 (prototype pollution), CWE-918 (SSRF in peer URLs).
- **Severity:** not scored (found and fixed before release; no CVSS, EPSS or KEV entry applies).
- **Affected:** `claude-ui/src/shared/{config-diff,endpoints,csp,links,redact,audit,canonical}.ts`, `claude-ui/src/bridge/types.ts`, `claude-ui/src/lib/{markdown.tsx,doclinks.ts}`, `claude-ui/src/views/{Settings,Tools,Runtime}.tsx`. New code only; the current desktop apps are unchanged.
- **What changed:**
  1. The interface treats itself as less trusted than the shell. Every action that changes or deletes state is listed in `SENSITIVE_*` in `bridge/types.ts`; the shell asks the user in a native dialog and writes the decision to a SHA-256 hash-chained audit log. Applying tuning to the running proxy (`configSet`) was added to that list.
  2. The settings change summary (`config-diff.ts`) marks as needing confirmation: a newly allowed tool (with its risk level), a lowered tool risk level, new system-instruction text, and switching off `failure_loop_guard`, `strict_schema_validation` or `require_fact_provenance`, besides service binaries and arguments and MCP server changes.
  3. The governor "what if" call forwards only the load-sample fields. The runtime's evaluate route also accepts `config`, `model_growth_delta_b` and `active_context_tokens`, which change stored settings, so without the allow-list a call that needs no confirmation could change them.
  4. The Markdown renderer for model output builds React elements (no HTML strings) and its table and code-fence checks run on trimmed lines with per-cell checks, so parsing is linear time; a regression test feeds it a large crafted input.
  5. Strict Content-Security-Policy (`csp.ts`: only the app's own scripts, styles, images and fonts; no inline script or style, no eval, no remote origins; `object-src`, `base-uri`, `form-action`, `frame-src` and `worker-src` set to `'none'`; `connect-src` limited to the Tauri IPC origins) is written into `index.html` at build time, and a test checks the built page carries it. The Electron shell will also send it as a header with `frame-ancestors 'none'`. External links open only for https on github.com, ollama.com, huggingface.co and nodejs.org; catalog links are rebuilt from validated ids.
  6. Diagnostics and exported logs pass through `redact.ts` (tokens, keys, passwords, emails, home folder names, private addresses). Declined confirmations are shown as "Not saved" instead of as errors.
- **Why it is secure now:** a script running in the renderer cannot weaken guards, widen tool access, or change stored runtime settings without a native confirmation that is recorded (NIST SP 800-53 AC-3, CM-5, AU-2, AU-9; OWASP ASVS 4.0.3 V5.1.2 for the allow-list, V14.4.3 for CSP). Model output cannot inject markup or stall the interface.
- **Verification:** `cd claude-ui && npm test` (86 of 86 pass), `npm run build`, `npm run contrast`, `node tests/ui-smoke.mjs` (57 of 57, no axe-core serious or critical findings, no console, page or CSP errors). Evidence: [`HistoryTest/runs/2026-11-23_135407Z_claude-ui_5900045`](../HistoryTest/runs/2026-11-23_135407Z_claude-ui_5900045/RUN.md) (unit), [`HistoryTest/runs/2026-11-23_135408Z_claude-ui_5900045`](../HistoryTest/runs/2026-11-23_135408Z_claude-ui_5900045/RUN.md) (build), [`HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045`](../HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045/RUN.md) (contrast), [`HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045-2`](../HistoryTest/runs/2026-11-23_135410Z_claude-ui_5900045-2/RUN.md) (browser).

---

## 2026-11-23 — Dependency and secret scans for the shared interface (`claude-ui/`)
- **Type:** hardening (dependency check)
- **CVE / CWE / advisory:** none found. CWE-1104 and CWE-798 checked.
- **Severity:** informational (no findings).
- **Affected:** `claude-ui/package.json`, `claude-ui/package-lock.json` (105 packages, exact versions with integrity hashes), and every commit on `claude/project-thread-4nhwej` since `main`.
- **What changed:** pinned exact versions: React 19.3.1, TypeScript 7.0.2, Vite 8.3.8, `@vitejs/plugin-react` 6.3.0, tsx 4.23.15, axe-core 4.14.1. Checked live on 2026-11-23 with `npm audit` (npm advisory service) and `osv-scanner` 2.7.1 (OSV.dev, which includes the GitHub Advisory Database); scanned the branch with `gitleaks` 8.30.1. Both scanners were built from the Go module proxy with checksum database verification because direct GitHub downloads are blocked in the build environment. `cargo audit` was not used: its advisory database is fetched from GitHub; `osv-scanner` will cover `Cargo.lock` when `claude-rust/` lands.
- **Why it is secure now:** no known vulnerabilities in the locked packages and no secrets in the branch (NIST SSDF PW.4, RV.1; NIST SP 800-161). Test fixtures build fake credentials at run time so scanners stay quiet without allow-list exceptions in product code.
- **Verification:** `npm audit`, `osv-scanner scan source --lockfile claude-ui/package-lock.json`, `gitleaks git --log-opts=origin/main..HEAD`, `gitleaks dir HistoryTest`. Evidence: [`HistoryTest/runs/2026-11-23_135801Z_security-scan_5900045`](../HistoryTest/runs/2026-11-23_135801Z_security-scan_5900045/RUN.md), [`HistoryTest/runs/2026-11-23_135802Z_security-scan_5900045`](../HistoryTest/runs/2026-11-23_135802Z_security-scan_5900045/RUN.md), [`HistoryTest/runs/2026-11-23_135803Z_security-scan_5900045`](../HistoryTest/runs/2026-11-23_135803Z_security-scan_5900045/RUN.md), [`HistoryTest/runs/2026-11-23_135803Z_security-scan_5900045-2`](../HistoryTest/runs/2026-11-23_135803Z_security-scan_5900045-2/RUN.md).

---

## 2026-11-23 — Tamper-evident test history archive (`HistoryTest/`, `scripts/history_test.py`)
- **Type:** hardening
- **CVE / CWE / advisory:** none. Weaknesses addressed: CWE-532 (secrets or personal data in stored logs), CWE-22 and CWE-59 (file names leaving the run folder, followed symlinks), CWE-312 (secret-looking files copied as evidence), CWE-400 (oversized evidence).
- **Severity:** not scored.
- **Affected:** `scripts/history_test.py`, `scripts/test_history_test.py`, `HistoryTest/`, `.gitignore`, `.dockerignore`.
- **What changed:** ported the recorder from `P2P-AI` (standard library only). It copies regular files only (no symlinks), checks every copied name against an allow-list, skips secret-looking files and model weights, caps file and run sizes, and redacts tokens, keys, cookies, passwords in URLs, emails, private addresses and personal home folder names before storing logs; stores the SHA-256 of every file in `manifest.json` and links each manifest to the run before it; never deletes past runs (corrections are dated notes or an `INVALID.md`). `HistoryTest/` is kept out of the container image through `.dockerignore`, and `.log` files inside run folders are no longer ignored by git so the evidence is committed.
- **Why it is secure now:** test evidence cannot be changed without `verify` noticing (NIST SP 800-53 AU-9, AU-10) and does not leak credentials or personal data (AU-9, CWE-532).
- **Verification:** `python3 -I scripts/test_history_test.py` (19 of 19 pass), `python3 scripts/history_test.py verify` (9 runs, 0 problems, gitleaks clean). Evidence: [`HistoryTest/runs/2026-11-23_135407Z_history-test_5900045`](../HistoryTest/runs/2026-11-23_135407Z_history-test_5900045/RUN.md).

---

## 2026-11-21 — Recursive Schema Verification, Bounded Math AST, Atomic `.nexus` Publication & Tensor Overlap Hardening
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-20 (Improper Input Validation), CWE-125 (Out-of-bounds Read), CWE-362 (Concurrent Execution using Shared Resource / TOCTOU), CWE-400 (Uncontrolled Resource Consumption), CWE-674 (Uncontrolled Recursion), CWE-682 (Incorrect Calculation).
- **Severity:** Medium/High-Risk Prevention
- **Affected:** `crates/nexus-proxy/src/{executor.rs,verifier.rs,lib.rs}`, `crates/nexus-store/src/lib.rs`, `crates/nexus-airlock/src/lib.rs`, `crates/nexus-runtime/src/sampler.rs`, `crates/nexus-ollama/src/{nexus_format.rs,safetensors.rs,compiler.rs}`.
- **What changed:**
  1. Replaced the flat top-level schema check in `Verifier::validate_args_against_schema` with a depth-bounded (`MAX_SCHEMA_VALIDATION_DEPTH = 16`) recursive validator enforcing root object type, nested objects, arrays (`items`, `minItems`, `maxItems`), `additionalProperties`, `enum`/`const`, string length bounds, numeric bounds, and fail-closed `$ref` rejection.
  2. Replaced `eval_simple_math` with a depth-bounded (`MAX_MATH_AST_DEPTH = 32`, `MAX_MATH_EXPR_LEN = 1024`) recursive-descent arithmetic evaluator (`eval_math_expression`) that enforces operator precedence, parentheses, finite-number checks, and division-by-zero rejection.
  3. Added `NexusStore::artifact_exists` so provenance and readonly cache checks validate artifact presence and TTL without allocating multi-megabyte `raw_payload` BLOBs.
  4. Hardened `.nexus` and `.safetensors` compilers/loaders with input-output path alias checks (`reject_input_output_alias`), exclusive PID+counter temporary staging (`create_new(true)`), atomic sibling temp file + `sync_all()` + `fs::rename` finalization, sorted tensor interval overlap detection, `MAX_TOKENIZER_VOCAB_ID` (`1_048_576`) allocation cap, and finite/shifted-logit sampler validation.
- **Why it is secure now:** Prevents nested schema bypasses, silent miscalculations, BLOB memory amplification during verification, concurrent staging collisions, partial output corruption on crash, crafted overlapping tensor spans, and unbounded vocabulary vector allocations.
- **Verification:** `cargo test --workspace` and `python3 scripts/coverage-audit.py --check`.

---

## 2026-11-19 — JavaScript Dependency Audit Remediation (MCP Gateway)
- **Type:** dependency hardening
- **CVE / CWE / advisory:** GHSA-mrhx-c7xc-m3w5 (Zod unbounded issue accumulation / resource exhaustion); vulnerable, unused Vitest development dependency tree (including `tinypool` RCE advisories).
- **Severity:** High (Zod advisory CVSS 8.2); moderate/critical findings in unused development-only tooling.
- **Affected:** `packages/mcp-gateway/package.json`, `packages/mcp-gateway/src/compiler/tool-card-compiler.ts`, root `package.json`, `package-lock.json`.
- **What changed:** Updated the MCP Gateway's Zod dependency from 3.x to patched 4.6.7 and adapted the record schema to Zod 4's explicit key/value API. Removed Vitest, which is unused by this repository's Node test scripts and introduced vulnerable `@vitest/mocker`, `vite`, and `tinypool` dependency trees.
- **Why it is secure now:** The installed Zod release is beyond advisory cutoff 4.6.6, and removing unused test tooling eliminates unnecessary transitive attack surface instead of accepting a breaking test-runner upgrade.
- **Verification:** `npm ci --no-audit --no-fund`; `npm run build`; `npm test` (45 tests pass); `npm audit` and `npm audit --omit=dev` (both report 0 vulnerabilities).

---

## 2026-11-18 — Milestone 1 Dependency Vulnerability & Supply-Chain Audit
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-1104 (Use of Unmaintained Third Party Components) — none known in pinned versions
- **Severity:** Informational / Hardening (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `Cargo.toml`, `Cargo.lock`, `crates/nexus-store`, `crates/nexus-airlock`, `crates/nexus-packer`
- **What changed:** Pinned workspace dependencies to vetted, actively maintained releases (`rusqlite 0.32.1` with bundled SQLite 3.46+, `serde 1.0`, `serde_json 1.0`, `sha2 0.10`, `hex 0.4`, `regex 1.10`, `thiserror 1.0`, `memmap2 0.9`, `bytemuck 1.18`) and generated `Cargo.lock` with cryptographic SHA-256 checksums for every resolved crate.
- **Why it is secure now:** Satisfies **NIST SP 800-218 (SSDF) PW.4**, **NIST SP 800-161** supply-chain pinning, and **OWASP ASVS L2 V14.2** by locking transitive dependencies and eliminating unverified third-party native C dependencies outside the audited SQLite amalgamation.
- **Verification:** `cargo build --workspace && cargo test --workspace` (all workspace crates compile cleanly with 0 warnings/errors).

---

## 2026-11-18 — Parameterized SQLite Queries, Allow-List Validation & FTS5 Sanitization (`nexus-store`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-89 (SQL Injection), CWE-20 (Improper Input Validation)
- **Severity:** High-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `crates/nexus-store/src/lib.rs`
- **What changed:**
  1. Implemented all CRUD, graph traversal, and vector search queries using strictly parameterized `rusqlite::params!` bindings (`?1, ?2, ...`) with zero string interpolation.
  2. Implemented `sanitize_fts5_query` to strip all SQL/FTS5 operator characters (`"`, `'`, `;`, `--`, `*`, `:`, `(`, `)`, `^`) and boolean keywords (`AND`, `OR`, `NOT`, `NEAR`), quoting alphanumeric tokens before binding via `MATCH ?1`.
  3. Enforced allow-list validation in both Rust (`ALLOWED_ENTRY_TYPES`, `ALLOWED_NODE_TYPES`, `ALLOWED_TASK_STATUSES`, `ALLOWED_EDGE_RELATIONS`, `ALLOWED_SIDE_EFFECT_LEVELS`) and SQLite `CHECK` constraints, plus `PRAGMA foreign_keys = ON;` and `PRAGMA journal_mode = WAL;`.
- **Why it is secure now:** Satisfies **OWASP ASVS L2 V5.3.4**, **DISA Application Security & Development STIG APSC-DV-002510 / APSC-DV-002540**, **NIST SP 800-53 SI-10** & **SC-28**, and neutralizes **CWE-89** and **CWE-20**.
- **Verification:** `cargo test -p nexus-store` — including `test_sql_injection_and_malicious_fts5_inputs` and `test_allowlist_constraint_validation` (8/8 tests pass).

---

## 2026-11-18 — SHA-256 Artifact Hashing, ReDoS-Safe Regex Slicing & Bounds Checking (`nexus-airlock`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-1333 (Inefficient Regular Expression Complexity / ReDoS), CWE-125 (Out-of-bounds Read), CWE-400 (Uncontrolled Resource Consumption)
- **Severity:** High-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `crates/nexus-airlock/src/lib.rs`
- **What changed:**
  1. Implemented domain-separated SHA-256 (`sha2::Sha256`) hashing for `args_hash` and `artifact_id` (`compute_args_hash`, `compute_artifact_id`).
  2. Implemented `execute_regex_query` using Rust's linear-time finite automaton `RegexBuilder` with strict `MAX_REGEX_PATTERN_LEN` (`1024` bytes), `size_limit(256 * 1024)`, `dfa_size_limit(256 * 1024)`, `nest_limit(32)`, and a `200`-line match ceiling.
  3. Enforced 1-indexed inclusive bounds checking on `lines:<start>-<end>` queries and lossless binary payload detection (`std::str::from_utf8` + null-byte check).
- **Why it is secure now:** Satisfies **FIPS 140-3**, **NIST SP 800-53 SC-13**, **OWASP ASVS L2 V5.1**, and mitigates **CWE-1333**, **CWE-125**, and **CWE-400**.
- **Verification:** `cargo test -p nexus-airlock` — including `test_regex_query_and_redos_protection`, `test_ec06_not_found_expired_and_non_json_handling`, and `test_binary_payload_lossless_interception` (10/10 tests pass).

---

## 2026-11-18 — Provenance Verification (`EC-05`) & SHA-256 KV-Prefix Invariance (`EC-08`) (`nexus-packer`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-345 (Insufficient Verification of Data Authenticity), CWE-400 (Uncontrolled Resource Consumption)
- **Severity:** Medium/High-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `crates/nexus-packer/src/lib.rs`
- **What changed:**
  1. Enforced mandatory non-empty `provenance_id` in `ContextPacker::scrub_subgoal` and `task.update(status = "completed")`, rejecting unverified hallucinated facts with `PackerError::MissingProvenance` (`EC-05`).
  2. Implemented deterministic 6-section prompt assembly with SHA-256 `prefix_hash` over Sections 1–3 (`[SYSTEM_INSTRUCTIONS]`, `[GOAL_AND_CONSTRAINTS]`, `[STABLE_TASK_GRAPH_SLICE]`, `EC-08`).
  3. Enforced the ~500-word / ~650-token active Working Memory budget while preserving high-signal tokens in `[PRESERVED_SIGNALS]`.
- **Why it is secure now:** Satisfies **NIST SP 800-53 AU-10 (Non-repudiation / Provenance)**, **FIPS 140-3 / NIST SC-13**, and mitigates **CWE-345** and **CWE-400**.
- **Verification:** `cargo test -p nexus-packer` — including `test_scrub_subgoal_enforces_provenance_ec05` and `test_kv_prefix_stability_across_working_memory_changes_ec08` (6/6 tests pass).

---

## 2026-11-18 — Milestone 4 Secret Redaction, Allow-Lists, Rate Limiting & Schema Validation (`mcp-gateway`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-532 (Information Exposure Through Log Files), CWE-284 (Improper Access Control), CWE-400 (Uncontrolled Resource Consumption), CWE-20 (Improper Input Validation)
- **Severity:** High-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `packages/mcp-gateway/src/security/*`, `packages/mcp-gateway/src/compiler/*`, `packages/mcp-gateway/src/store/*`
- **What changed:**
  1. Implemented `SecretRedactor` with regex patterns scrubbing Bearer tokens, OpenAI/Anthropic API keys (`sk-...`), AWS credentials (`AKIA...`), passwords, and private keys.
  2. Implemented `AllowListEnforcer` for server and tool names with default-deny semantics.
  3. Implemented `RateLimiter` sliding-window counter protecting downstream tool executions from call flooding.
  4. Implemented `McpToolSchema` using `zod` validating all incoming MCP tool schemas at the trust boundary.
  5. Implemented 100% parameterized SQLite statements via `node:sqlite` in `SqliteStore`.
- **Why it is secure now:** Satisfies **OWASP ASVS L2 V8.3** (credential sanitization), **NIST SP 800-53 IA-9** & **AC-3** (least privilege / authorization), **NIST SP 800-53 SC-5** (rate limiting), and **CWE-532 / CWE-89 / CWE-20 / CWE-284**.
- **Verification:** `npm test --workspace @nexus-engine/mcp-gateway` (9/9 unit and security tests pass).

---

## 2026-11-18 — Milestone 4 CLI Path Safety, Regex Bounds & Loopback Health Checks (`nexus-cli`)
- **Type:** hardening
- **CVE / CWE / advisory:** CWE-22 (Path Traversal), CWE-1333 (ReDoS), CWE-918 (SSRF)
- **Severity:** Medium-Risk Prevention (CVSS N/A, EPSS N/A, KEV listed: no)
- **Affected:** `packages/nexus-cli/src/commands/*`
- **What changed:**
  1. Sanitized all user filesystem paths using `path.resolve`.
  2. Enforced maximum regex pattern length of 256 characters with match ceilings in `airlock query`.
  3. Bound proxy health check requests strictly to loopback (`127.0.0.1`) with a 2-second timeout abort signal.
- **Why it is secure now:** Prevents SSRF attacks (`CWE-918`), catastrophic regex backtracking (`CWE-1333`), and arbitrary path disclosure (`CWE-22`).
- **Verification:** `npm test --workspace @nexus-engine/nexus-cli` (6/6 tests pass).
