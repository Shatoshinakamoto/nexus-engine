# Changelog

All notable changes to the **NEXUS Engine (`nexus-engine`)** project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- **Persistent feasibility-research goal (N8 / M9)**: keep the large-model/low-resource north star active through model, compiler, runtime and hardware changes; revisit it each major milestone and release-planning cycle, record dated evidence and failed hypotheses, and maintain falsifiable experiments without treating current infeasibility as permanent impossibility.
- **Adaptive benchmark & user-targeted tuning roadmap (N7 / M8)**: documented a future opt-in desktop workflow where users specify an output tok/s target (e.g. 100), model/context and quality/resource constraints; NEXUS profiles the actual device, runs bounded repeated inference trials, ranks measured configurations and explains infeasible targets rather than promising impossible speed. This is a plan, not implemented functionality; see `docs/roadmap/NXLLM-ROADMAP.md` §6 and `docs/features/baseline-runner.md`.
- **GGUF / Ollama ingestion prototype (roadmap N2)**: `research/converter/gguf_reader.py` — dependency-free, bounds-checked GGUF v2/v3 reader; dequantisation for F32, F16, BF16, Q8_0, Q4_0 and Q4_K; Absmean ternary quantisation; 2-bit trit packing; per-tensor fidelity (cosine/MSE/sparsity/compression); `convert.py` CLI for inspecting a model or an Ollama blob; 12 offline unit tests; wired into `make converter-test`, `make validate`, CI and release-check Gate A4.
- **Desktop space split (F-21)**: `desktop/electron` (shipping shell) and `desktop/rust` (Tauri 2 + React/TS port target) with per-shell READMEs and a shared-contract umbrella doc. CI, Makefile, coverage audit and release-check follow the new paths.
- **Model discovery + catalog (F-22 / M7)**: `model-registry.js` (read-only, symlink-safe, bounded scan of Ollama / HF / LM Studio / NEXUS roots, 7 format classifiers, inventory summary) and `catalog.js` (Ollama, Hugging Face, Mamba/SSM, ternary registry; allow-listed egress; search-URL builders; listing normalisation; pull → inspect → convert → register → serve plans).
- **Swarm topology editor (F-23 / M7)**: `graph.js` + `graph-session.js` — MoE router (experts, top-k, temperature, capacity, balancing loss), cluster shard (nodes, strategy, VRAM, offload), conversion, runtime and OpenAI sink nodes; immutable edits, clamping, cycle rejection, validation with error/warn levels, JSON persistence.
- **Command Center UI v2**: five tabs (Overview, Models, Swarm graph, Chat, Settings) with a node board, generated inspector controls (sliders/selects/toggles), model inventory, catalog search and pull planner, preferences persisted to storage.
- **Browser preview**: `preview.html` + `mock-bridge.js` render the identical markup with demo data (drift guarded by a test).
- **Tauri scaffold**: `desktop/rust` with `models.rs` (std-only scanner + unit tests), Tauri commands, and a React/TypeScript frontend shell.
- **Roadmap**: `docs/roadmap/NXLLM-ROADMAP.md` — layered architecture, honest status board, the two user paths, Ollama compression specifics, and the N1–N8 plan with exit gates.
- Desktop/electron tests: **68** cases (was 28).
- **Desktop Command Center (`desktop/`, F-21 / M6)**: Electron shell that supervises `nexus-proxy` and surfaces the HTTP contract.
  - `src/lib/supervisor.js` — `shell:false` spawn, `/health` readiness polling, exponential restart backoff (500 ms → 15 s, max 3), bounded 400-entry log ring buffer, `SIGTERM` → `SIGKILL` shutdown.
  - `src/lib/proxy-client.js` — loopback-only client for all 9 proxy endpoints, `AbortController` timeouts, structured `ProxyError`.
  - `src/lib/ipc-guard.js` — IPC channel / proxy action allow-lists plus a 1 MiB payload ceiling.
  - `src/main.js` + `src/preload.js` + `src/renderer/` — sandboxed window (`contextIsolation`, `sandbox`, no `nodeIntegration`, CSP `default-src 'none'`), tray menu, health/state/chat/tool/airlock/log panels.
  - `desktop/electron/test/` — 28 `node --test` cases (client, supervisor, IPC guard, main-process wiring with a stubbed `electron`, and the renderer controller against a fake DOM) that need no Electron binary or display.
- **Scope coverage gate**: `scripts/coverage-audit.py` cross-checks `PROJECT.md`, `docs/`, `tests/e2e/`, `desktop/electron/test/`, the Axum router and the CLI command table, writes `docs/COVERAGE.md`, and fails CI (`--check`) when a scope loses its docs or tests. Wired into `make coverage`, `make validate`, `npm run coverage` and the `js` CI job.
- **Docs**: `docs/features/desktop-app.md`, README desktop section, Gate G in `docs/RELEASE-VALIDATION.md`, Gate 8 in `RELEASE_CHECKLIST.md`, `F-21` + `M6` in `PROJECT.md`.
- **Public-facing root README.md**: Project overview, architecture at a glance, quick-start commands, measured efficiency wins, and status table suitable for public release.
- **End-user tutorials**:
  - `docs/user-guide/getting-started.md` — install, build, mock/real proxy, CLI, troubleshooting.
  - `docs/user-guide/using-with-clients.md` — Continue.dev, Open WebUI, curl, Python/OpenAI client examples.
- **Developer convenience**:
  - `scripts/run-proxy.sh` — simple launcher with sensible defaults and mock-mode support.
  - `Makefile` — common targets (`build`, `release`, `proxy`, `mock-proxy`, `test-e2e-validate`, etc.).
  - `scripts/fix-e2e-paths.py` — one-shot script to replace hard-coded antigravity paths in the E2E harness with portable dynamic detection.
  - `tests/e2e/README.md` — how to validate and run the suite + known path issue.
- **Agent Handoff**: `HANDOFF.md` summarizing current milestone status and prioritized next actions.
- Updated `docs/README.md` to index the new user-guide section.

### Changed
- **CI rebuilt as a real release gate** (`.github/workflows/ci.yml`): Rust release build + workspace unit tests + binary artifact, TypeScript build/tests + CLI smoke, suite validation, and a fail-independent 4-tier E2E matrix uploading JSON reports and logs.
- **Node baseline raised to 22.5+** in `package.json`, README, CI, and guides — the gateway/CLI import native `node:sqlite`.
- Canonical package manager is npm (`package-lock.json`); pnpm instructions removed from the README and getting-started guide.
- `Makefile` expanded: `install`, `test-rust`, `test-js`, `validate`, `e2e`, `e2e-tier1..4`, `e2e-report`, `fmt`, `lint`, `audit`, `docker-build`, `docker-run`.
- E2E harness paths are fully portable (`REPO_ROOT` from `__file__`, `NEXUS_E2E_SCRATCH` override); remaining antigravity-specific references removed from docs and docstrings.

### Added
- **Release workflow** (`.github/workflows/release.yml`): tagged `v*` builds package Linux/macOS/Windows binaries and publish a GitHub release with generated notes.
- **Container stack**: multi-stage `Dockerfile` (non-root UID 10001, healthcheck, both tracks) and `docker-compose.yml` with an optional Ollama profile.
- **Developer bootstrap**: `scripts/setup-dev.sh` (toolchain checks, npm build, `.venv` + numpy/scipy/safetensors, suite validation).
- **Languages & governance**: `LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, PR template, issue templates, `rust-toolchain.toml`, `.dockerignore`, `.github/workflows/README.md`.
- **Track 2 documentation**: `docs/track2/README.md` (pipeline + runnable walkthrough, storage-vs-entropy bits, guarantees/limits) and `docs/track2/weight-compiler.md` (CLI, input validation, algorithm, manifest schema, calibration metrics, exit codes, performance notes).
- **`scripts/release-check.sh`**: one-command M5/release validation that runs
  every gate, writes `e2e-reports/summary.md` plus per-tier JSON, and exits
  non-zero on failure (`make release-check`).
- **CI aggregate gate**: a single required `Release gate` check that fails
  unless the Rust, TypeScript, validation, and all E2E tier jobs succeed.
- **`docs/RELEASE-VALIDATION.md`**: ordered M5 runbook with triage loop, expected counts, CI/container gates, close-out steps, and known constraints.
- `research/weight-compiler/requirements.txt` pinning numpy/scipy/safetensors.
- npm scripts `e2e:validate`, `e2e:tier1..4`, `e2e`.
- `.gitignore` entries for `scratch/`, `e2e-reports/`, `coverage/`, logs.

### Fixed
- **Binary name in release packaging**: the ternary binary is `nexus-ternary`
  (`[[bin]]` name), not `nexus-ternary-kernels`. Dockerfile, CI staging, and the
  release workflow now use the correct name (CI also publishes a compatibility
  alias).
- **Proxy CLI environment contract**: `nexus-proxy` now reads the documented
  `NEXUS_PROXY_HOST`, `NEXUS_PROXY_PORT`, and `NEXUS_OLLAMA_URL` variables
  (previously `NEXUS_HOST`, `NEXUS_PORT`, `OLLAMA_URL`). `NEXUS_MOCK_OLLAMA` is
  parsed with an explicit boolean parser accepting `1/0/true/false`, and
  `--mock-ollama[=true|false]` is honored; a stray `0` can no longer enable mock
  mode.
- **Compose default**: `docker compose up` now starts in mock mode
  (`NEXUS_MOCK_OLLAMA=1`); real Ollama is `NEXUS_MOCK_OLLAMA=0 docker compose
  --profile ollama up --build`.
- `docs/configuration/environment-variables.md` rewritten to list only
  variables the code actually reads, with a separate "reserved" table for
  planned names.
- Feature docs for `nexus-ir` and `nexus-ternary` now show the real CLI flags (`inspect <path>`, `route <manifest> --domain`, `quantize --rows/--cols`, `matmul --rows/--cols`).
- Duplicate `COPY` instruction removed from the Dockerfile.
- `tests/e2e/README.md` rewritten: the "known issue / must fix first" section is gone; it now documents prerequisites, scratch handling, filtering, and exit codes.

### Known Issues / Next
- Run the 4 E2E tiers and complete M5 (see `docs/RELEASE-VALIDATION.md`).
- GitHub Actions runs queued without a runner in the scaffolding sandbox, so the pipeline's first live run is still pending.
- `cargo fmt`/`clippy` are informational in CI until the baseline is cleaned; tighten to blocking after M5.

---

## [0.1.0-m4] - 2026-11-18

### Added
- **TypeScript MCP Gateway (`packages/mcp-gateway`, `F-11`)**:
  - Implemented `McpHostPool` using `@modelcontextprotocol/sdk` supporting both stdio child processes (`StdioClientTransport`) and remote SSE streams (`SSEClientTransport`).
  - Implemented `compileToolCard` compiling verbose MCP JSON schemas into compact SQLite `ToolCard` rows (`id = "<server>:<tool>"`, `capability_tags`, `one_line_purpose <= 15 words`, `compact_signature`, `full_schema_json`, `side_effect_level`, `embedding`).
  - Implemented multi-granular signed feature-hashing for deterministic 64-dimensional float32 L2-normalized embeddings (`computeDeterministicEmbedding`) matching `crates/nexus-store`.
  - Implemented `SecretRedactor` automatically scrubbing Bearer tokens, OpenAI/Anthropic API keys (`sk-...`), AWS credentials (`AKIA...`), passwords, and private keys.
  - Implemented `RateLimiter` sliding-window throttling per server/tool bucket.
  - Implemented `AllowListEnforcer` for server and tool authorization gating.
  - Implemented `SqliteStore` embedding `node:sqlite` `DatabaseSync` with WAL journaling, FTS5 triggers, and parameterized queries.
  - Added full test suite (`packages/mcp-gateway/tests/mcp-gateway.test.ts`) covering redactions, rate limits, allow-lists, compilation, and storage.
- **Developer CLI (`packages/nexus-cli`, `F-16`)**:
  - Implemented developer command-line interface executable via `node packages/nexus-cli/dist/index.js` or `nexus-cli`.
  - Implemented `status` command inspecting row counts in SQLite tables (`artifacts`, `episodic_memories`, `task_nodes`, `task_edges`, `tool_cards`) and checking HTTP proxy health (`127.0.0.1:11435/health`).
  - Implemented `tools register` command importing tool definitions from JSON files into SQLite.
  - Implemented `tools route` command testing hybrid BM25 + vector cosine similarity search.
  - Implemented `graph inspect` command visualizing task nodes and directed relational edges.
  - Implemented `airlock query` command executing structural slice queries (`lines:A-B`, `jsonpath:$.path`, `section:hdr`, `regex:pat`).
  - Implemented `benchmark` command executing comparative baseline benchmarks.
  - Added integration test suite (`packages/nexus-cli/tests/nexus-cli.test.ts`).
- **Comparative Baseline Runner (`benchmarks/baseline-runner`, `F-02`)**:
  - Implemented comparative benchmark runner executable via `node benchmarks/baseline-runner/dist/index.js` or `nexus-benchmark`.
  - Defined 20 realistic MCP tools with complete, realistic schemas (`fs_read_file`, `fs_write_file`, `fs_list_dir`, `git_status`, `git_log`, `git_diff`, `db_query`, `db_execute`, `http_fetch`, `http_post`, `docker_ps`, `docker_logs`, `search_code`, `search_docs`, `lint_check`, `test_run`, `secret_scan`, `jira_get_issue`, `slack_post_message`, `s3_download`).
  - Implemented multi-step evaluation tasks comparing Vanilla Baseline vs. NEXUS-CT Middleware vs. Track 2 Ternary Runtime.
  - Empirically verified $\ge 90\%$ schema token reduction (**97.57%** achieved).
  - Empirically verified $> 85\%$ Data Airlock payload token reduction (**99.84%** achieved).
  - Empirically verified $100\%$ cache hit on repeated `readonly` invocations.
  - Empirically verified Failure Memory runaway loop prevention ($0$ redundant calls).
  - Added unit test suite (`benchmarks/baseline-runner/tests/baseline-runner.test.ts`).
- **Full Documentation & Security Suite (`docs/`, `F-20`)**:
  - Updated `docs/README.md` master index.
  - Added feature specifications: `docs/features/{mcp-gateway,nexus-cli,baseline-runner,nexus-proxy,nexus-ir,nexus-ternary-kernels}.md`.
  - Added command documentation: `docs/commands/{nexus-cli,baseline-runner,nexus-proxy,nexus-ir,nexus-ternary}.md`.
  - Added configuration guides: `docs/configuration/{environment-variables,mcp-servers}.md`.
  - Added supporting file schemas: `docs/files/{tool-card-schema,nexus-ir-manifest}.md`.

### Security
- Enforced strict `zod` declarative schema validation on untrusted MCP tool schemas and arguments (`CWE-20`, `NIST SP 800-53 SI-10`).
- Enforced automated credential scrubbing in `SecretRedactor` (`CWE-532`, `OWASP ASVS V8.3`).
- Enforced server and tool allow-lists via `AllowListEnforcer` (`CWE-284`, `CWE-863`).
- Enforced throughput ceilings in `RateLimiter` (`CWE-400`, `NIST SP 800-53 SC-5`).
- Enforced 100% parameterized SQLite bindings in `SqliteStore` (`CWE-89`).
- Enforced loopback restriction (`127.0.0.1`) and bounded timeouts on proxy health probes (`CWE-918`).

---

## [0.1.0-m1] - 2026-11-18

### Added
- **Cross-Platform Monorepo Layout & Workspace Manifests (`F-01`)**:
  - Created root `Cargo.toml` workspace uniting Track 1 (`crates/nexus-store`, `crates/nexus-airlock`, `crates/nexus-packer`, `crates/nexus-proxy`) and Track 2 (`crates/nexus-ir`, `crates/nexus-ternary-kernels`).
  - Created root `package.json` and `tsconfig.json` configuring strict TypeScript workspaces (`packages/*`, `benchmarks/*`).
  - Added `.gitignore` excluding `.agents/`, `target/`, `node_modules/`, `dist/`, `.venv/`, `*.db*`, `.env*`, `*.pem`, and `*.key`.
- **Unified Transactional SQLite State & Hybrid Retrieval Store (`crates/nexus-store`, `F-03`, `F-09`, `F-12`)**:
  - Implemented `NexusStore` backed by `rusqlite` (`bundled` with FTS5) with `PRAGMA foreign_keys = ON;` and `PRAGMA journal_mode = WAL;`.
  - Created the 5 core tables (`artifacts`, `episodic_memories`, `task_nodes`, `task_edges`, `tool_cards`) and 2 synchronized FTS5 virtual tables (`episodic_memories_fts`, `tool_cards_fts`).
  - Implemented little-endian float32 `BLOB` vector serialization (`encode_embedding_blob`, `decode_embedding_blob`), `cosine_similarity`, and multi-granular signed feature-hashing `compute_deterministic_embedding`.
  - Implemented hybrid FTS5 `bm25()` + cosine similarity rank fusion for `recall_memories` (strictly respecting `budget_tokens`, `EC-07`) and `route_tools` (top-k `ToolCard` routing with `low_confidence` detection, `EC-02`).
- **Data Airlock Tool Output Interceptor & Structural Query Engine (`crates/nexus-airlock`, `F-05`, `F-08`)**:
  - Implemented `Airlock::intercept` passing tool outputs `<= 250` tokens through (`AirlockOutcome::PassThrough`) and intercepting outputs `> 250` tokens (or binary payloads) into `NexusStore` (`AirlockOutcome::Intercepted`, `EC-01`).
  - Implemented deterministic SHA-256 hashing (`compute_args_hash`, `compute_artifact_id`) and `~30-token` structural Concept Map generation across JSON, Markdown, plain text/logs, and binary payloads.
  - Implemented `Airlock::query_artifact` supporting `lines:<start>-<end>` (1-indexed inclusive), `jsonpath:<$.path>` / `$.path`, `section:<header>`, and ReDoS-safe `regex:<pattern>` with `NotFound` vs. `Expired` TTL disambiguation (`EC-06`).
- **Token-Budgeted Context Packer, KV-Prefix Stabilizer & Working Memory Scrubber (`crates/nexus-packer`, `F-06`, `F-07`, `F-08`, `F-09`, `F-10`)**:
  - Implemented `ContextPacker::pack_prompt` enforcing a ~500-word active Working Memory budget while preserving high-signal identifiers, file paths, numbers, code snippets, and latest errors (`[PRESERVED_SIGNALS]`).
  - Implemented deterministic 6-section KV-Prefix ordering (`[SYSTEM_INSTRUCTIONS]`, `[GOAL_AND_CONSTRAINTS]`, `[STABLE_TASK_GRAPH_SLICE]`, `[EPISODIC_CONCEPTS]`, `[AVAILABLE_TOOL_ENGRAMS]`, `[DYNAMIC_WORKING_MEMORY]`) with SHA-256 `prefix_hash` computed over Sections 1–3 (`EC-08`).
  - Implemented `ContextPacker::scrub_subgoal` collapsing completed subgoals into verified `Fact` nodes with mandatory non-empty `provenance_id` (`EC-05`) and flushing intermediate turns from Working Memory.
  - Implemented the 4 built-in virtual tool handlers (`capability.find`, `artifact.query`, `memory.recall`, `task.update`) and `NEED_CAPABILITY: <tag>` parser.
- **Living Documentation & Security Suite (`docs/`, `F-20`)**:
  - Added `docs/README.md`, `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, `docs/specs/*`, `docs/features/{nexus-store,nexus-airlock,nexus-packer}.md`, and `docs/files/sqlite-schema.md`.

### Security
- Enforced 100% parameterized SQLite queries (`?1, ?2, ...`) and allow-listed FTS5 `MATCH` token sanitization in `crates/nexus-store` (`CWE-89`, `OWASP ASVS V5.3.4`, `DISA STIG APSC-DV-002510`).
- Enforced allow-list validation on `entry_type`, `node_type`, `status`, `relation`, `side_effect_level`, and `confidence` (`CWE-20`, `NIST SP 800-53 SI-10`).
- Enforced FIPS 140-3 / NIST SP 800-53 SC-13 approved SHA-256 hashing (`sha2`) for `args_hash`, `artifact_id`, and KV-cache `prefix_hash`.
- Enforced linear-time finite automaton regex execution with `256 KiB` DFA/NFA size limits and `<= 32` AST nesting in `crates/nexus-airlock` (`CWE-1333`).
- Enforced mandatory non-empty `provenance_id` verification on completed subgoals and distilled `Fact` nodes in `crates/nexus-packer` (`CWE-345`, `NIST AU-10`, `EC-05`).
