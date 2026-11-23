# Changelog

All notable changes to the **NEXUS Engine (`nexus-engine`)** project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- **Community Quorums Hub, Bundle Importer, Interactive Score Simulation & PR Publishing (`v2.7.0`, `packages/nexus-desktop`, `desktop/{electron,rust}`)**:
  - **Studio Backend & Security (`packages/nexus-desktop/src/{mcp-toolkits,server,knowledge}.ts`)**: Added diff-aware GitHub Raw registry sync (`addedIds`/`updatedIds`), `.nxquorum.json` & `.nxmcp.json` bundle importers (`POST /api/desktop/quorums/import`, `POST /api/desktop/mcp/toolkits/import`) with `CWE-798` secret-leak blocking and built-in ID protection, host-RAM fit estimation (`estimateQuorumActiveRamMb`) and `gh` CLI availability detection (`checkGhCliStatus`) on `GET /api/desktop/quorums`, and full `prepareQuorumPublishPackage` / `prepareToolkitPublishPackage` packaging endpoints (`POST /api/desktop/{quorums,mcp/toolkits}/publish`) supporting secret-scrubbed `.nxquorum.json`/`.nxmcp.json` bundles, SHA-256 digests, deliberation receipts, pre-filled GitHub Issue/PR & Edit URLs, optional local `scripts/generate-registry.mjs --merge && --check` staging, and fail-closed `gh pr create`. Added Wiki Topic `#15` (`community-quorum-publishing`), Tutorial `#11` (`tut-11-publish-community-quorum`), and API Catalog `v2.7.0` Family 12 endpoints.
  - **Desktop Studio UI (`packages/nexus-desktop/public/`)**: Added **Community Quorums Hub** (custom `owner/repo` + `branch` sync, category chips `All`/`Community`/`Built-in`/`My Custom`, dynamic `#tag` facets, host RAM fit badges, `.nxquorum.json` file upload & JSON import drawer, 1-click `Load` / `Fork & Remix` / `Simulate`), per-seat simulation score sliders (`0.00–1.00`) + Clean/Adversarial VETO presets, **Publish to Community Quorums** panel with 4-point Readiness Checklist, and Tab 03 `.nxmcp.json` import + `Publish Public MCP Package` / per-toolkit `Publish PR`.
  - **Electron & Tauri Parity (`desktop/electron`, `desktop/rust/frontend`)**: Added Community Quorums Hub filter/cards, `.nxmcp.json`/`.nxquorum.json` import, Clean/Adversarial VETO presets, `Verify & Publish` PR composer, and `https://github.com/` allow-list in Electron `main.js` `shell:openExternal` across synced `index.html`/`preview.html`, plus matching Community Quorum preset browser, importer, and publisher in Tauri `App.tsx`.
- **Multi-Runtime MCP Toolkits, Public GitHub-Attached Registry & Graphical Custom/Community Quorums (`v2.6.0`, `registry/`, `crates/nexus-runtime`, `packages/nexus-{cli,desktop}`, `desktop/{electron,rust}`)**:
  - **Public GitHub-Attached Registry (`registry/`, `scripts/generate-registry.mjs`)**: Added public browseable catalogs [`registry/mcp-toolkits.json`](../registry/mcp-toolkits.json) (`20` curated popular MCP toolkits spanning `npx`, `uvx`, `npm`, `python`, `docker`, and native `binary` executables) and [`registry/community-quorums.json`](../registry/community-quorums.json) (`4` built-in core + `4` community voting council presets), plus deterministic `node scripts/generate-registry.mjs [--check]` Markdown directory generator [`registry/README.md`](../registry/README.md).
  - **Core Runtime Custom Quorums (`crates/nexus-runtime/src/{fourth_mode.rs,server.rs}`)**: Implemented `QuorumRegistry`, `CustomQuorumDefinition`, `QuorumMemberSpec`, `QuorumVotingRule`, weighted consensus + arbiter `VETO` evaluation (`nxquorum_` receipts), `GET/POST /v1/nexus/quorums`, `DELETE /v1/nexus/quorums/:quorum_id` (protecting built-ins), `POST /v1/nexus/quorums/evaluate`, and `custom_quorum_id` slice resolution on `POST /v1/nexus/slices/configure`.
  - **Developer CLI (`packages/nexus-cli`)**: Added `nexus-cli tools catalog`, `tools add`, and `registry generate [--check]` supporting multi-runtime command/env scrubbing and optional SQLite ToolCard registration.
  - **Desktop Studio (`packages/nexus-desktop` `v2.6.0`), Electron (`desktop/electron`) & Tauri (`desktop/rust`)**: Added Tab 03 Multi-Runtime Public MCP Registry Browser (runtime filter chips, `PATH` binary readiness pills, `raw.githubusercontent.com` SSRF-guarded sync, secret-scrubbed Gateway & PR JSON export, opt-in stdio JSON-RPC `initialize`+`tools/list` live probing) & Custom Builder, Tab 05 **Graphical Custom & Community Quorum Designer** (live SVG Slice Topology diagram, interactive Role Seat/Weight/Arbiter-Veto editor, deliberation simulator, PR exporter), Wiki topics `13–14`, Tutorials `9–10`, and API Docs Family `12`, synchronized across Electron (`tabToolkits`/`viewToolkits` w/ strict allow-listed `toolkits:catalog` & `quorums:manage` IPC) and Tauri React UI (`toolchains/toolkits` tab).
- **End-to-End Backend Tuning Wiring, N9/M9 Analytic Device Tuner (`/v1/nexus/tune-for-device`), Endpoint Reset & Desktop UX v2.5.0 (`crates/nexus-{proxy,runtime}`, `packages/nexus-desktop/`, `desktop/{electron,rust}/`)**:
  - **`nexus-proxy` (`crates/nexus-proxy/src/`)**: Wired all `ProxyRuntimeTuning` parameters (`episodic_recall_budget_tokens`, `system_instructions_override`, `working_memory_max_words`, `airlock_threshold`, `top_k_tools`, `semantic_cache_enabled`, `readonly_cache_ttl_ms`, `failure_loop_guard`, `vision_dedup_enabled`, `active_model_mode`, `quality_tier`) directly through `executor.rs`, `workflows.rs`, `routes/airlock.rs`, `routes/chat.rs`, `routes/tools.rs`, and `routes/state.rs`, and added `POST /nexus/config/reset` (`33/33` unit/integration tests).
  - **`nexus-runtime` (`crates/nexus-runtime/src/{hardware.rs,server.rs}`)**: Added N9/M9 analytic roofline planner (`DeviceTuneRequest`, `DeviceTuneCandidate`, `DeviceTunePlan`, `TuneVerdict`, `HardwareProfile::evaluate_device_tune`) rejecting impossible single-host requests (`600B @ 100 tok/s`) honestly with `NOT_FEASIBLE_ON_THIS_PROFILE`, mounted `POST /v1/nexus/tune-for-device` and `POST /v1/nexus/runtime/config/reset`, and attached `x-nexus-runtime-mode`, `x-nexus-quality-tier`, and `x-nexus-context-tokens` response headers (`77` lib + `1` bin + `13` integration [`3` WGPU ignored]).
  - **`packages/nexus-desktop` (`v2.5.0`, `32/32` tests)**: Added Sidebar Active Mode & Preset Live Ribbon, 5-stage Chat Pipeline Flow SVG, N9/M9 **Tune for My Device** Feasibility Card (`POST /api/desktop/tune-for-device`), **Context Memory Scaling Comparison SVG** (`Transformer O(N)` vs `Mamba O(1)` vs `Fourth Mode M x #B`), expanded Dev Control Plane dials (`episodicRecallBudgetTokens`, `systemInstructionsOverride`, `defaultRepetitionPenalty`, `ramBudgetMb`), `POST /api/desktop/backend-config/reset`, Live vs Auto-Recommended Config Diff Table, Wiki Topic #9 (`n9-m9-device-tuner-and-reset`), and Tutorial #8 (`tut-8-tune-for-my-device`).
  - **`desktop/electron` (`81/81` tests) & `desktop/rust` (`12/12` Rust + esbuild TSX)**: Added synced **Quick Model Mode (1–4) × Low–Ultra Auto-Run Strip** in Electron Chat and persistently across Tauri screens, expanded live `/nexus/config` fields (`episodic_recall_budget_tokens`, `working_memory_max_words`, `readonly_cache_ttl_ms`, `failure_loop_guard`), and wired `configReset` (`POST /nexus/config/reset`) in IPC guard, proxy clients, mock bridge, and UIs.
- **Desktop Day-One Control Plane, Pure-Rust Tauri Modules, MCP Gateway/CLI Hardening & Parity Finalization (`crates/nexus-{store,runtime,proxy}`, `packages/nexus-desktop/`, `desktop/{electron,rust}/`, `packages/{mcp-gateway,nexus-cli}/`, `benchmarks/baseline-runner/`)**:
  - **`nexus-store` (`crates/nexus-store/src/lib.rs`)**: Added `ArtifactSummary`, `DatabaseStats`, `list_artifacts_metadata(limit)`, `list_sessions()`, `database_stats()`, `reconcile_gateway_tool_cards` with FTS cleanup, and FK-safe transactional `prune_expired_artifacts(now_ms)` with passive WAL checkpointing (`17/17` unit tests).
  - **`nexus-runtime` (`crates/nexus-runtime/src/{server.rs,fourth_mode_safeguards.rs}`)**: Implemented `POST /v1/nexus/sweeps/step`, `GET /v1/nexus/sweeps/certificates`, `POST /v1/nexus/state/persist`, deterministic domain contracts, and **Fourth Mode Configurable Domain Safeguards** (`SafeguardPolicyRegistry`, `12` user-toggleable domain safeguards w/ plain-English summaries, deep descriptions & ON/OFF examples, `authorized_pentest_lab` / `strict_airgap` / `autonomous_research_sandbox` presets, target `scope_allowlist`, immutable `configurable: false` sandbox core, `nxguard_<sha256>` audit receipts, and `GET/POST /v1/nexus/safeguards*` endpoints) (`72` lib + `1` bin + `13` integration [`3` GPU ignored]).
  - **`nexus-proxy` (`crates/nexus-proxy/src/`)**: Added bounded `VisionSessionCache` SHA-256 image deduplication, genuine live `/v1/chat/completions` upstream forwarding, upgraded JSON Schema verification (`allOf`/`anyOf`/`oneOf`/`not`/`pattern`/`uniqueItems`), Gateway tool reconciliation, bounded `FailureMemory`, and all `25` documented proxy routes including `/nexus/memories*`, `/nexus/failures*`, `/api/generate`, `/v1/models`, `/api/show`, `/api/ps`, `/nexus/packer/preview`, `/nexus/tools*`, `/nexus/artifacts`, `/nexus/airlock/*`, `/nexus/graph`, and `/nexus/state/*` (`32/32` unit/integration tests).
  - **`packages/nexus-desktop` & `src-tauri/`**: Added CSRF same-origin enforcement, decoded `//` SSRF collapsing, `modelsDir` reset in `/api/desktop/settings/reset`, daemon sandbox env flags (`NEXUS_MOCK_TOOLS`, `NEXUS_ALLOW_WRITE_TOOLS`, `NEXUS_FS_ROOT`) + `POST /api/desktop/services/logs/clear`, persisted chat sessions & tutorial steps, headless DOM fallback when `createElementNS` is unavailable, ARIA arrow-key tabs + focus-trapped `Ctrl+K` palette, Airlock upload + Episodic/Failure memory CRUD, `growDistributedClusterLive(500)` + `persistFourthModeStateLive`, Tab 05 **Configurable Domain Safeguards Console** (`#fm-sg-card`), Tab 06 Topic `configurable-safeguards` + Tutorial `tut-6-safeguards`, and Tab 07 Family 10 `/v1/nexus/safeguards*` API Docs in `v2.3.0` (`30/30` Studio tests; `src-tauri` `tauri` + `tauri-build` gated behind `--features native-webview` with `2/2` headless tests).
  - **`desktop/electron` & `desktop/rust`**: Added race-free `invokeWithHeaders` per-request telemetry, Overview `memories`/`failures`/`ps`/`v1/models` inspect, Chat `#generateBtn` + multi-turn `chatHistory`, `unlinkNode` disconnect, supervisor loopback `healthUrl` validation + child reap + timer cleanup, `.nxm`/`nexus-gguf` catalog filters, precise numeric `-A3B`/`-A2.7B` MoE tagging, offline `configurable-safeguards` Wiki topic + Tutorial 5 + `safeguards` API reference filter, and ARIA keyboard tabs across synced `index.html`/`preview.html` (`80/80` Electron tests); added pure-Rust `desktop/rust` modules (`models`, `catalog`, `graph`, `proxy_client`, `lib` `Drop` reaper) passing `12/12` headless `cargo test` alongside updated React/TS views (`frontend/` Vite build + `--features native-webview` GUI link remain host-dependent).
  - **`packages/mcp-gateway`, `packages/nexus-cli` & `benchmarks/baseline-runner`**: Added `405` GET-only HTTP guards, default loopback SSE SSRF validation + `allowRemoteSse`, bounded `RateLimiter` key buckets, expanded `SecretRedactor` rules, `ON CONFLICT DO UPDATE` FK-safe artifact upserts, Rust tokenization parity, missing index exports, optional `NEXUS_DB_PATH` store wiring in `service.ts` (`96/96` tests); prevented empty DB creation on read-only CLI commands, added `=== Header ===` Setext support, ms/`ttl <= 0` expiration parity, and clean `store.close()` (`8/8` CLI tests); verified dynamic Airlock line counts, `store.getArtifact()` roundtrips, computed routed schema tokens, and atomic report writes (`6/6` runner tests).
  - **Roadmap, Backlog, Fourth Mode & Architecture Spec Audit (`docs/`)**: Documented Capabilities `21–33` in `desktop-studio-nextgen-capabilities-brainstorm.md`, authored `docs/track2/fourth-mode-safeguards-architecture.md`, clarified SQLite FTS5 + float32 cosine vs `sqlite-vec`/`Tantivy` in `01_NEXUS_Architecture_and_Tech_Stack_Spec.md`, reconciled Fourth Mode concrete routes vs contract dispatch in `FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md` + `fourth-mode-500-plus-capabilities-encyclopedia.md`, checked off Gateway ToolCard reconciliation in `NXLLM-ROADMAP.md`, and verified `cargo test --workspace` (`220` passed, `4` WGPU ignored), `234/234` E2E, Tier 5 (`96/96` + `1/1`), `11/11` Gateway integration, Python (`111/114` [3 skipped]), and `16,860/16,860` capability checklist while leaving target-hardware LLM benchmarks (`N9/M9`), Docker smoke, `cargo-audit`, `desktop/rust/frontend` `npm install`, `--features native-webview` GUI builds, and signed desktop packaging open.

### Fixed
- **Local `#/...` JSON Pointer `$ref` & Schema Composition in `Verifier::validate_args_against_schema` (`crates/nexus-proxy/src/verifier.rs`) & Gateway Integration (`tests/security/run_gateway_proxy_integration.mjs`)**: Resolved strictly internal `#/...` `$ref` pointers (plus `$ref` siblings, `allOf`/`anyOf`/`oneOf`/`not`, `pattern`, and `uniqueItems`) safely within `MAX_SCHEMA_VALIDATION_DEPTH` while continuing to reject external `$ref` URIs (`CWE-918`), and aligned `run_gateway_proxy_integration.mjs` (`11/11`) to verify early Rust Verifier rejection (`422`) for nested `$ref`/RE2 `pattern` plus direct Gateway `/v1/tools/call` RE2 defense-in-depth rejection (`422`) with zero disk writes.
- **`T4-04` session-scoped `ToolCache` alignment (`tests/e2e/tier4_scenarios.py`)**: Supplied explicit `session_id="wf-pipeline-04"` for the repeated readonly cache verification step inside `T4-04`, matching the session-scoped `ReadonlyCacheKey` security hardening in commit `01192e1` (`234/234` E2E passing).
- **Bounded recursive-descent arithmetic evaluator (`D1` in `crates/nexus-proxy/src/executor.rs`)**: Replaced the single-split `eval_simple_math` toy parser with `eval_math_expression`, supporting operator precedence (`+`, `-`, `*`, `/`, `%`), unary `+`/`-`, nested parentheses `(...)`, length and recursion depth limits (`1024` chars, depth `32`), and explicit syntax/division-by-zero error reporting into failure memory.
- **Recursive JSON Schema tool argument validation (`D2` in `crates/nexus-proxy/src/verifier.rs`)**: Expanded `Verifier::validate_args_against_schema` from flat top-level property checks to a depth-bounded (`MAX_SCHEMA_VALIDATION_DEPTH = 16`) recursive validator enforcing root `type: "object"`, nested object schemas, array `items`/`minItems`/`maxItems`, `additionalProperties` (`false` or sub-schema), `enum`, `const`, string `minLength`/`maxLength`, numeric `minimum`/`maximum`/`exclusiveMinimum`/`exclusiveMaximum`, type unions, and unsupported `$ref` fail-closed rejection.
- **Fast SQLite `artifact_exists` check (`F-25` in `crates/nexus-store/src/lib.rs`, `crates/nexus-proxy/src/{verifier.rs,executor.rs}`)**: Added `NexusStore::artifact_exists` querying only `created_at, ttl` without loading multi-megabyte `raw_payload` BLOBs into memory during `Verifier::verify_task_update` and readonly cache validation.
- **Vision/media magic-byte & dimension extraction (`F-24` in `crates/nexus-airlock/src/lib.rs`)**: Added `inspect_binary_magic_headers` to `analyze_structure` so binary payloads (PNG, GIF87a/89a, JPEG, WEBP, PDF) populate `StructureMap.headers` with MIME type and pixel dimensions (`mime:image/png`, `dimensions:WxH`) for ~30-token Concept Maps while preserving `kind == "binary"` compatibility.
- **Sampler numerical safety (`B13` in `crates/nexus-runtime/src/sampler.rs`)**: Reject all-non-finite (`NaN`/`±Inf`) logit slices with `RuntimeError::InvalidInput` instead of silently returning token `0`, and compute `max_logit`-shifted softmax in `f64` before dividing by temperature to prevent small-temperature overflow.
- **Atomic `.nexus` staging publication, input/output alias guard, tensor interval overlap validation, and tokenizer vocab cap (`B3`, `B6`, `B7` in `crates/nexus-ollama/src/{nexus_format.rs,safetensors.rs,compiler.rs}`)**: Used PID+atomic counter exclusive staging files (`create_new(true)`), atomic sibling temp file + `sync_all()` + `fs::rename` publication, input/output path alias checks (`same_file_path`), sorted interval overlap validation on `.nexus` and `.safetensors` tensor spans, and `MAX_TOKENIZER_VOCAB_ID = 1_048_576` bounds checking.
- Switched the developer bootstrap, Makefile install target, and user/test instructions to `npm ci` so installs follow the committed lockfile and fail on lockfile drift.
- Changed MCP server authorization to fail closed: an omitted/empty server allow-list now denies all servers; added regression coverage for the enforcer and default host pool.
- Restricted stdio MCP child-process environments to platform essentials plus explicitly configured variables, preventing accidental inheritance of parent API keys, cloud credentials, and runtime injection variables.
- Preserved caller-supplied tool arguments when invoking authorized MCP tools; secret redaction is applied to returned output rather than mutating credentials before execution.
- MCP tool execution now requires the server to be connected and the tool to have been discovered/registered before a rate-limit bucket is allocated, preventing arbitrary tool-name calls from growing limiter state.
- Confined proxy filesystem read/list operations to an explicit `NEXUS_FS_ROOT`; no host filesystem is read by default, and path traversal/symlink escapes are rejected. Documented write/delete adapters as simulations.
- Added explicit release blockers for the missing live MCP bridge and required M5 Tier 5 adversarial test phase; the existing 234 tests cover only Tiers 1–4.
- Corrected the container and CI/release packaging to use the actual Cargo binary target `nexus-ternary`; missing required runtime binaries now fail the CI staging step instead of silently producing an incomplete artifact.
- Made the documented default Docker Compose startup use mock mode, and clarified that real Ollama mode must explicitly set `NEXUS_MOCK_OLLAMA=0`.
- Aligned Rust proxy environment-variable names with the published configuration reference; added explicit parsing for `NEXUS_MOCK_OLLAMA` values (`1/0`, `true/false`, etc.) and reject invalid values.
- Removed undocumented/unsupported Gateway environment-variable claims; Gateway security settings are documented as constructor options.
- Added a Docker image build and mock-mode health/API CI smoke test, including Track 2 binary and Python dependency checks.
- Expanded the runtime image to include Python 3 + NumPy/SciPy/SafeTensors and NOTICE; application/Python runtime layers are read-only and only `/data` is writable.

### Added
- **Fourth Model Mode (`nexus-evidence` / `Nexus-Native`) Core Source-Code Implementation (`crates/nexus-ollama/src/safetensors_nx.rs`, `crates/nexus-runtime/src/fourth_mode.rs`, `crates/nexus-runtime/src/server.rs`)**:
  - `SafeTensors-NX` 4096-byte OS page-aligned polyglot container writer/verifier (`CAP-001`, `CAP-029`), Dual-Transposed `Cell-Major` 4KB FFN `Micro-Cells` (`CAP-002`, `CAP-003` eliminating `down_proj` strided column page faults), 64-D Concept Centroid Lookahead Router with Cauchy-Schwarz orthogonal fast-skip (`CAP-004`, `CAP-009`, `CAP-048`), Super-Weight sparse COO outlier preservation (`CAP-181`), per-tile SHA-256 Merkle verification (`CAP-005`), standalone `#B` sub-model carving (`CAP-014`), and the Append-Only Cell Allocation Table (`CAT`) supporting Surprise-Driven Expert Mitosis (`CAP-121`–`CAP-123`) and `< 5 ms` Surgical Unlearning by Merkle lineage hash (`CAP-368`).
  - Dynamic `600B <-> M × #B` Slicer enforcing the Shared-Trunk Zero-Duplication memory law (`CAP-011`, `CAP-012`, `CAP-049`), Progressive 600B Dataset/Weight Cycler (`incremental_turns` & `exhaustive_sweep`) with live 600-slice Cortical Coverage Heatmap, `< 16 MB` resumable checkpoints, and 600B Proof-of-Coverage Certificates (`CAP-041`–`CAP-071`), 6-Port Parallel Typed Output Head (`H_text`, `H_epistemic`, `H_compute_trap`, `H_state_delta`, `H_halt`, `H_pointer` `<COPY_SPAN>`, and Proof-Carrying Receipts `CAP-321`–`CAP-365`), `Titans`/`MIRAS-YAAD` Huber-loss outlier-resistant test-time surprise memory with `MEMORA` simplex projection (`CAP-084`–`CAP-087`), `Cognitive Git` neural state branching (`fork`, `revert`, `diff`, `merge` `CAP-401`–`CAP-404`), Verifier-gated `.nxdataset` self-training ledger with Airlock secret scrubbing (`CAP-124`–`CAP-140`, `CAP-207`), binary `Latent Thought Packet` (`NXLP`) codec (`CAP-405`, `CAP-406`), Hardware Proprioception SLA Governor (`CAP-407`, `CAP-545`), and 11 live `/v1/nexus/*` Developer API endpoints in `nexus-runtime`.
- **Fourth Model Mode 16,860-Capability Encyclopedia (`.md` & `.txt`) & `SafeTensors-NX` / `.nxm` v2 Architecture Brainstorm (`docs/track2/fourth-mode-and-nextgen-format-brainstorm.md`, `docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md`, `docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.txt`)**: Documented the two-tier container strategy (`SafeTensors-NX` maintained fork vs. `.nxm` v2 8-segment cognitive container), Dual-Transposed `Cell-Major` 4KB micro-cells + Horizon-$K$ Lookahead DMA routing solving the `600B -> 1B` dynamic execution barrier, user-configurable `$M \times #B$` multi-slice concurrency (`--slice-size #B --concurrency M`), turn-over-turn incremental 600B weight/dataset cycling vs. single-prompt exhaustive 600B deep-audit sweeps, declarative private shared database & knowledge mesh networking (`nexus-mesh.toml`), 80 next-gen Developer API endpoints (`/v1/nexus/*`), the 5-fork ecosystem roadblock strategy (`SafeTensors-NX`, `Tokenizer-NX`, `Ollama-Blob-NX`, `MCP-NX`, `Ternary-ISA`), and 16,860 individually specified capabilities (`CAP-001`–`CAP-16860`, including +1,000 per section across Domains I–XIII and +2,000 in Domain XIV Built-In Developer API Services) in both Markdown and Plain-Text formats.
- **Persistent feasibility-research goal (N10 / M10):** keep the large-model/low-resource north star active through model, compiler, runtime and hardware changes; revisit every major milestone and release-planning cycle, retain dated evidence and failed hypotheses, and refresh falsifiable experiments without treating current infeasibility as permanent impossibility.
- **Adaptive benchmark & user-targeted tuning roadmap (N9 / M9):** document an opt-in local workflow for target output tok/s, device/model profiling, repeated real inference trials, quality/resource budgets, measured recommendations and evidence-based infeasibility reporting. This is planned; it is not an implemented tuner.
- **Electron desktop shell and graph/catalog UI (F-29–F-31):** add the separate `desktop/electron` control surface, read-only model discovery/source catalog, validated swarm graph editor, browser preview, and 68 headless logic tests; these complement (rather than replace) `packages/nexus-desktop`.
- **GGUF research prototype:** keep the limited Python GGUF dequantize/ternary fidelity prototype as a separately tested reference alongside the integrated native `nexus-ollama` compiler; it is not the broad production conversion path.
- End-user deployment and security guide covering loopback publishing, the unauthenticated proxy boundary, mock/real Ollama operation, persistent SQLite state, backup hygiene, and troubleshooting.
- **Public-facing root README.md**: Project overview, architecture at a glance, quick-start commands, measured efficiency wins, and status table suitable for public release.
- **End-user tutorials**:
  - `docs/user-guide/getting-started.md` — install, build, mock/real proxy, CLI, troubleshooting.
  - `docs/user-guide/using-with-clients.md` — Continue.dev, Open WebUI, curl, Python/OpenAI client examples.
- **Developer convenience**:
  - `scripts/run-proxy.sh` — simple launcher with sensible defaults and mock-mode support.
  - `Makefile` — common targets (`build`, `release`, `proxy`, `mock-proxy`, `test-e2e-validate`, etc.).
  - `scripts/fix-e2e-paths.py` — one-shot script to replace hard-coded antigravity paths in the E2E harness with portable dynamic detection.
  - `tests/e2e/README.md` — portable suite validation, execution, and diagnostics.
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
- **`docs/RELEASE-VALIDATION.md`**: ordered M5 runbook with triage loop, expected counts, CI/container gates, close-out steps, and known constraints.
- `research/weight-compiler/requirements.txt` pinning numpy/scipy/safetensors.
- npm scripts `e2e:validate`, `e2e:tier1..4`, `e2e`.
- `.gitignore` entries for `scratch/`, `e2e-reports/`, `coverage/`, logs.

### Fixed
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
