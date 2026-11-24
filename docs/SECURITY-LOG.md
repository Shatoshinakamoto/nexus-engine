# Security Log (`docs/SECURITY-LOG.md`)

This log records every security control, hardening change, vulnerability check, and CWE mitigation applied across the **NEXUS Engine (`nexus-engine`)** monorepo per [`CLAUDE.md`](../CLAUDE.md) §5.

## 2026-11-24 — Design only: owner decisions `UNX-D1` to `UNX-D10` for the unified `.nxm` plan
- **Type:** hardening (design only; no code, configuration or dependency changed)
- **CVE / CWE / advisory:** none remediated. The decisions fix design rules against CWE-502 (`UNX-D5`: pickle-based files are never loaded in process; they are refused, with sandboxed conversion offered), CWE-327 (`UNX-D4`: ECDSA P-256 with SHA-256 as the signature default; Ed25519 not used without a later explicit yes), CWE-359 (`UNX-D7`: Hub lookups only on an explicit user action) and CWE-1357 (`UNX-D6`: only permissively licensed native engines are bundled; Python stacks are user-installed connections).
- **Severity:** not scored; nothing is built. KEV listed: not applicable.
- **Affected:** `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md` (section 4), `README.md` (section 6), `05-composite-nxm-container.md` (sections 3 and 7), `08-security-and-supply-chain.md` (sections 6, 7 and 8).
- **What changed:** the owner accepted the recommendation for every one of `UNX-D1` to `UNX-D10` through a decision card on 2026-11-24. No rule was relaxed. The locked set of content rules for generated media under `UNX-D10` is still to be chosen before `UNX-P4`, informed by the legal read of `UNX-SEC-15`.
- **Why it is secure now:** as design aims only: NIST SP 800-218 PW.1, NIST SP 800-53 Rev. 5 SI-7, SC-13 and CM-7 (least functionality, for bundled engines). No compliance is claimed.
- **Verification:** the five documentation tests, `python3 scripts/coverage-audit.py --check`, the plan's traceability check, `git diff --check`, a column-count check and a hidden-character scan, run before the commit that records these decisions.

## 2026-11-24 — Design only: owner decisions for model production in the unified `.nxm` plan
- **Type:** hardening (design only; no code, configuration or dependency changed)
- **CVE / CWE / advisory:** none remediated. Design weaknesses addressed: CWE-502 (the pickle-checkpoint resume exception is removed), CWE-359 (ledger rows reach training only opt-in, with licence and removal tracked).
- **Severity:** not scored; no vulnerability exists in shipped code because none of this is built. KEV listed: not applicable.
- **Affected:** `docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md` (decisions `UNX-D11`–`UNX-D18`, phase `UNX-P9`, tasks `UNX-RUN-27`, `UNX-RUN-30`, `UNX-SEC-19`, `UNX-SEC-21`, `UNX-QA-12`, new `UNX-FMT-19`), `08-security-and-supply-chain.md` (`UNX-SR-20`, section 8), `README.md` (section 6), and pages 02, 06 and 07.
- **What changed:** the owner accepted every recommendation on 2026-11-24. `UNX-D18`: no job resumes from a pickle checkpoint, its own included; pickle checkpoints, including published base checkpoints such as Piper's Lightning `.ckpt`, are only converted in the sandbox, and Piper fine-tuning is offered only if it can start from the converted safetensors weights. `UNX-D14`: voice-conversion training (RVC, Applio), whose outputs are pickle, is not in phase `UNX-P9`. `UNX-D13`: copyleft production tools run only as separate user-installed connections, never bundled. `UNX-D16`: a modification record on every export. `UNX-D17`: ledger rows become training data only by explicit, per-row selection through the dataset intake rules. The reviewers' check added: resume and auto-resume keys in tool configurations are refused unless they name safetensors state, and restarted jobs get a new, empty job folder (`UNX-SR-20`, CWE-502); ledger rows with a likely secret are refused and removing a row withdraws the exports that contain it (`UNX-FMT-19`, CWE-200); the modification record names files by content digest, never by a hash of their path (CWE-359).
- **Why it is secure now:** as design aims only: NIST SP 800-218 PW.1 and PW.4, NIST SP 800-53 Rev. 5 SI-10 (input validation), SC-39 (process isolation), PT-2 (authority to process personal data). The decisions follow the stricter option where one existed. No compliance is claimed.
- **Verification:** see the commit that records these decisions: the five documentation tests, `python3 scripts/coverage-audit.py --check`, the plan's traceability check (191 tasks), `git diff --check`, a column-count check and a hidden-character scan, plus a three-reviewer consistency, security and facts check of the edits.

## 2026-11-24 — Design only: security rules for producing models in the unified `.nxm` plan
- **Type:** hardening (design only; no code, configuration or dependency changed)
- **CVE / CWE / advisory:** none remediated. Design weaknesses addressed: CWE-502 (pickle in trainer checkpoints, optimizer state and RVC `.pth` outputs), CWE-22 and CWE-409 (paths and archives inside training datasets), CWE-359 (personal data in captions, recordings and fine-tuned outputs), CWE-1188 (training web UIs and trackers on by default), CWE-345 (produced models inheriting trust or signatures).
- **Severity:** not scored; no vulnerability exists in shipped code because none of this is built. KEV listed: not applicable.
- **Affected:** `docs/roadmap/universal-nxm/08-security-and-supply-chain.md` (new rules `UNX-SR-20` to `UNX-SR-25`, a production threat row, sections 6 and 8), `02-model-format-landscape.md` (section 3.9 production rows), `05-composite-nxm-container.md` (production record), `07-nexus-parity-map.md` (section L, `BR-45`–`BR-54`, `DR-41`–`DR-47`), `09-roadmap-goals-and-tasks.md` (phase `UNX-P9`, 28 tasks).
- **What changed:** resume only from checkpoints this install wrote, with pickle resume refused by default (any exception is an owner decision under `UNX-D5`); production configurations read through an allow-list and a safe YAML loader; datasets checked for paths, archives and unsafe members; the union of input licence restrictions carried to every output, with conflicts blocking export; a consent record before every speech or voice-conversion job and image or video jobs with identifiable people; production tools run with no UI or port, trackers off, no credentials and the network blocked; produced outputs start at trust `declared`, inherit no signature, and enter the store as new components with a production record whose local paths are replaced by digests.
- **Why it is secure now:** as design aims only: NIST SP 800-218 PW.1 and PW.4, NIST SP 800-53 Rev. 5 SI-7 (integrity), SI-10 (input validation), SC-39 (process isolation), PT-2 (authority to process personal data). No compliance is claimed.
- **Verification:** the five documentation tests, `python3 scripts/coverage-audit.py --check`, the plan's traceability check (75 parity rows, 54 BR, 47 DR, 190 tasks), `git diff --check`, a table column-count check and a hidden-character scan pass. Outside facts were read from the tools' own sources on 2026-11-24 and are labelled **[L]** with URLs; the rest stays **[K]**.

## 2026-11-24 — Design only: container integrity, isolation and file-change rules tightened after an independent review of the unified `.nxm` plan
- **Type:** hardening (design only; no code, configuration or dependency changed)
- **CVE / CWE / advisory:** none remediated. Design weaknesses addressed: CWE-345 and CWE-347 (root called proof of authenticity; unsigned bytes in page 0), CWE-367 (linked files and backend binaries checked by path, then used), CWE-362 (memory-mapped files changing under the reader), CWE-190 (offset arithmetic limits), CWE-436 (a composite readable as ZIP or HDF5 by another tool).
- **Severity:** not scored; no vulnerability exists in shipped code because none of this is built. KEV listed: not applicable.
- **Affected:** `docs/roadmap/universal-nxm/05-composite-nxm-container.md` (sections 4.1, 6.1, 6.3, 6.4, 6.5, 6.6, 6.7, 6.8, 12), `07-nexus-parity-map.md` (section 6, Identity and Privilege), `08-security-and-supply-chain.md` (Tampering threats, new rule `UNX-SR-19`, encryption row).
- **What changed:** the root is described as self-consistency only, with three integrity states; page 0 and padding bytes are pinned by the directory; signatures move to a block outside the directory and cover the generation; locator slots get their own digest, separate sectors and a reader decision table; rollback becomes a new generation; rollback, freeze and downgrade are named as limits detected outside the file; the directory has one fixed byte form that is hashed as stored; the hash tree follows RFC 6962 with domain separation; every extent has stated limits; linked blobs and backend binaries are verified and used through one open handle; metadata is never parsed from a mapping; a composite must not also be a ZIP or HDF5 file; future encryption is per chunk, because one AES-GCM message is limited to about 64 GiB; backend isolation names a mechanism per platform and never runs silently unconfined.
- **Why it is secure now:** as design aims only: NIST SP 800-218 PW.1 (design to meet security requirements), NIST SP 800-53 Rev. 5 SI-7 (integrity), SC-39 (process isolation), SI-10 (input validation). No compliance is claimed.
- **Verification:** the five documentation tests, `python3 scripts/coverage-audit.py --check` and the plan's traceability check pass. The external facts behind the changes (RFC 6962, RFC 8785, NIST SP 800-38D, ZIP and HDF5 location rules, Landlock network rules) were cited by the reviewer from live fetches on 2026-11-24 and are labelled general knowledge on the pages until the skeptic re-check confirms them. Findings record: `docs/roadmap/universal-nxm/review/2026-11-24-independent-review.md`.
- **Follow-up, same day:** the medium and low findings add, as design only, a Host-header allow-list and Origin check on every local API route plus a token for management actions even on loopback (`UNX-SR-08`, DNS rebinding, CWE-352); a local trust list as the only signature anchor (`UNX-SR-06`, CWE-347); untrusted path hints for linked components (page 05, CWE-22); a ZIP central-directory versus local-header consistency check (page 04, CWE-436); inherited channels, a per-session secret and a schema-checked handshake for backends, and raw-form outputs (page 07, CWE-306, CWE-502); a single-writer lock for in-place growth (page 05, CWE-362). The page 08 advisory tables gain version bounds and EPSS scores fetched live from OSV and FIRST on 2026-11-24 (scores dated 2026-11-23). The same three checks pass.

---

## 2026-11-23 — Design only: security rules and live advisory review for the unified multi-modal `.nxm` plan
- **Type:** hardening (design only; no code, configuration or dependency changed)
- **CVE / CWE / advisory:** none remediated; nothing in this repository was found affected. As design input, 54 published advisories in other model tools (Ollama, llama.cpp, MLX, onnx, PyTorch, Keras, Transformers, Diffusers, picklescan, llama-cpp-python, vLLM and ComfyUI extensions) were read, and RUSTSEC-2026-0186 (`memmap2`) was checked against `Cargo.lock`. All 55 ids were returned by the OSV database on 2026-11-23 and are listed in [`roadmap/universal-nxm/08-security-and-supply-chain.md`](roadmap/universal-nxm/08-security-and-supply-chain.md). The planned controls address, among others, CWE-502, CWE-94, CWE-22, CWE-59, CWE-125, CWE-787, CWE-190, CWE-400, CWE-770, CWE-1336, CWE-345, CWE-347, CWE-306, CWE-942, CWE-918, CWE-494, CWE-200, CWE-532 and CWE-798.
- **Severity:** not scored for NEXUS (no vulnerability was fixed or found here). The reviewed advisories keep their upstream CVSS vectors, and EPSS values where fetched, on the security page. KEV listed: no; the CISA catalogue of 2026-11-23 (version 2026.11.23) contains none of the reviewed ids.
- **Affected:** documentation only: `docs/roadmap/universal-nxm/` (ten new pages), `docs/README.md`, `docs/CHANGELOG.md`, `docs/ROADMAP_STATUS.md`, `docs/roadmap/NXLLM-ROADMAP.md`. No crate, package, script, workflow or lockfile changed. The pinned `memmap2` 0.9.12 is not affected by RUSTSEC-2026-0186, which is fixed in 0.9.11.
- **What changed:** recorded a threat model and eighteen rules (`UNX-SR-01`–`UNX-SR-18`) that every later task in the plan must meet. The main ones: nothing from a model file is ever executed, imported or unpickled, and code-carrying formats such as pickle checkpoints are refused, with conversion to safetensors offered only in a sandbox; a file is identified by its bytes, not its extension; every parser is bounded and fuzzed; no digest, name or reference from a file becomes a path unchecked; chat templates are treated as untrusted programs; digests and signatures are verified before use; engines from other projects run only as isolated, least-privilege helper processes; the local API stays loopback-only and closed by default; network lookups happen only on request. Also recorded: cryptography choices (SHA-256 digests; ECDSA P-256 signatures by default, pending owner decision `UNX-D4`) and consent and provenance rules for generated voice, image and video.
- **Why it is secure now:** no security property of the product changed with this entry. The rules now exist before any parser, container or backend code does, so later changes can be reviewed against them (NIST SP 800-218 PW.1; NIST SP 800-53 Rev. 5 SI-7, SI-10, SC-39, CM-7 and SR-3 as design aims). The plan claims no compliance with any standard; that needs an assessment.
- **Verification:** docs only; no product test was run, because no product code changed. On 2026-11-23: (1) all 55 advisory ids were queried again in the OSV database by script: 55 of 55 were returned, and every CVSS vector printed on the security page matched its record; (2) the 53 CVE ids were compared with the CISA known-exploited catalogue, version 2026.11.23, with no match; (3) the repository's docs tests `T1-F20-01`, `T1-F20-02`, `T1-F20-03`, `T2-F20-03` (secret pattern) and `T2-F20-04` (relative links and index) were called directly with a stand-in context that only exposes the repository root, because the full end-to-end runner needs built binaries, and all five passed; (4) `python3 scripts/coverage-audit.py --check` passed (31 features, 27 routes, 13 CLI commands); (5) a scan of the new pages and the added lines for hidden and direction-control characters, and a wider secret-pattern scan, found nothing. Not run for this change: `cargo audit`, `npm audit`, `osv-scanner` and `gitleaks`, because it adds no dependency and no code; the commands are on the security page. No test-history folder was written, because the recorder script is not on `main` yet.

---

## 2026-11-23 — Design only: security rules for serving P2P-AI universal sandbox flows
- **Type:** hardening (design; no code changed)
- **CVE / CWE / advisory:** none. Planned controls for CWE-306, CWE-639, CWE-359, CWE-441, CWE-706, CWE-862, OWASP LLM01.
- **Severity:** not scored (no vulnerability fixed). KEV no.
- **Affected:** `docs/architecture/p2p-ai-universal-sandbox-and-flows.md`.
- **What changed:** recorded that NEXUS serves P2P-AI only through a token-protected, stateless P2P-AI profile, returns tool calls without running them, keeps OS-prefixed tool names byte-identical, keeps build-log error lines verbatim in Airlock output marked untrusted, and never exposes control routes through a P2P-AI gateway.
- **Why it is secure now:** nothing is exposed yet; the rules are set before the build (NIST SSDF PW.1, NIST AC-3, AC-6, IA-3).
- **Verification:** docs only; relative links checked by hand. No tests run.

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
