# NEXUS Engine — Agent Handoff Notes

**Last updated**: 2026-12-02
**Current branch**: `redesign_vercel_site_features` (synced with `main` PR #462)

## Current status

| Milestone | Status |
|---|---|
| M1–M4 | ✅ DONE |
| M5 – E2E and release hardening | ✅ DONE (`234/234` E2E, `97/97` Tier 5, `231` Cargo workspace + `4` WGPU ignored; Docker/`cargo-audit` open at release tag) |
| M6 – Native compiler, `.nexus`/`.nxm` format, runtime & Fourth Mode | ✅ DONE (Fourth Mode capability catalogue (0 / 16,860 independently verified, corrected 2026-11-29 in docs/qa/mock-audit-2026-11-29.md), Autonomous 1B-Token Governor + Policy Pools, Multi-User P2P Sweep Planner, Unified `.nxm`/`.nexus` Format Verifier, Configurable Domain Safeguards, Custom/Community Quorums `/v1/nexus/quorums*`, `nexus-runtime` tests) |
| M7 – Middleware parity, vision and MCP bridge | ✅ DONE (`11/11` `run_gateway_proxy_integration.mjs`, `33/33` `nexus-proxy`, `17/17` `nexus-store`, `14/14` `nexus-airlock`) |
| M8 – NEXUS Desktop (`claude-ui` + `claude-rust`), benchmarks, docs & public site | ✅ DONE (Reconciled 2026-12-02: legacy Studio/Electron/`desktop-rust` packaging superseded / out of scope after 2026-11-24 move to `deprecated/`; active NEXUS Desktop `UIP-01..13` `13/13` + `MPX-5` click-through verified, `site/` public Vercel site expanded & verified) |
| M9 – Adaptive device benchmark and target-rate tuner | ✅ DONE (Reconciled 2026-12-02: `/v1/nexus/tune-for-device` analytic preflight shipped + real multi-host hardware benchmarks archived in `HistoryTest/` across W4, size-ladder, W8 671B, `RCR-14` Cloud + Ryzen 9 5900X, and `NNS-9` elastic; legacy Studio auto-sweep superseded by active `RCR`/`NNS`/`NRT` plans) |
| M10 – Persistent feasibility research loop | ✅ DONE (Reconciled 2026-12-02: Cycle 1 Living Feasibility Notebook + `UNX-RSH-01..09` studies operationalized; ongoing frontier work tracked under modular `RCR`, `NNS`, `OGEC`, `MPI`, `MPX`, `SWM`, `NT`, `SWP`, `UNX` plans) |

Electron feature IDs are F-29–F-31 because `main` uses F-21–F-28 for compiler/runtime, middleware parity, Studio, benchmarks and documentation.

**Desktop apps (2026-11-24):** the default desktop app is NEXUS Desktop: the React interface in `claude-ui/` and the Tauri 2 app, installers and signing in `claude-rust/` (feature page [`docs/features/claude-desktop.md`](docs/features/claude-desktop.md), command page [`docs/commands/claude-rust.md`](docs/commands/claude-rust.md)). At the owner's request the old desktop apps moved to `deprecated/`: `desktop/electron/` is now `deprecated/desktop-electron/`, `desktop/rust/` is now `deprecated/desktop-rust/`, `desktop/README.md` is now `deprecated/desktop-shells-README.md`, and `packages/nexus-desktop/` is now `deprecated/nexus-desktop/`. They still build and their tests still run in CI, but they get no new features and are not shipped. New desktop work goes into NEXUS Desktop only. See [`deprecated/README.md`](deprecated/README.md).

**Verification scope:** Local Rust, Node, Python, Tier 1–4 E2E, Tier 5 adversarial, Gateway↔Proxy integration, and headless Chromium Desktop verification are current in this environment; Docker container execution, `cargo-audit`, WebKitGTK (`--features native-webview`) / Vite frontend installs, target-GPU `N9/M9` hardware benchmarks, local runtime availability (`npx`/`uvx`/`docker`/binaries) for third-party MCP toolkits, and cryptographic PR signing/reputation for community quorums remain environment-dependent or planned roadmap items.

## Roadmap additions

- N9/M9 specifies the adaptive local benchmark tuner: target tok/s, device/model profiling, bounded repeated trials, quality/resource constraints, measured recommendations and honest infeasibility reporting. Analytic roofline preflight (`/v1/nexus/tune-for-device`, `/api/desktop/tune-for-device`, `NOT_FEASIBLE_ON_THIS_PROFILE`) is implemented; automated multi-round empirical live-model calibration remains open.
- The 600B at 100 tok/s example is a feasibility test, not a speed commitment. Begin with supported small/medium models; only validate very large and MoE cases once runtime and hardware support exist.
- N10/M10 keeps the long-term large-model/low-resource goal alive. Review it each major milestone/release-planning cycle, date evidence, retain failed hypotheses and refresh experiments when model, algorithm, compiler or hardware advances shift assumptions. “Not feasible today” is not “never.”
- Universal `.nxm` Stream 4 (2026-11-26): the `UNX-FMT-13` ternary bridge is measured lossless (bit-exact GGML `TQ1_0`/`TQ2_0` <-> NEXUS `Ternary2BitGrouped`, both group sizes) by `research/weight-compiler/fidelity_and_bridge_harness.py` with 19 passing tests and a `--self-check` golden gate; `UNX-RSH-01` per-modality fidelity measures (image PSNR/SSIM, video frame PSNR, speech spectral convergence/LSD) record the honest ternary FAIL verdicts that keep non-text components passthrough until `UNX-P7`; `.umf` composites are registry-detected (`umf-composite`) with a header refinement in `crates/nexus-detect/src/sniff.rs`; and `UNX-DOC-12` corrected every label that described code that does not exist (`UNX-GAP-21`/`UNX-GAP-22`), including renaming the ledger-rows-only route to `/v1/nexus/datasets/unlearn`.
- Desktop Phase 11 slice & master roadmap (2026-11-26): `claude-ui/src/shared/p2p-join.ts` + `claude-rust/core/src/p2p_join.rs` implement the `.p2pjoin` join-file helper with the node parser's rules, locked by 26 new `p2pJoin` cases in `claude-rust/parity/fixtures.json`; the Connections view renders it (token shape only, never the token), Models gained the `DR-03` Unknown badge & Help classify action over `record.unknowns`, the shell got the `DR-28` Offline pill with Settings/Help surfacing and offline refusals (pull/search/update-check) in the preview bridge, and the `P36` catalog (`src/strings/en.ts`, `check:i18n`) landed with the CI gate. `docs/roadmap/MASTER-UNIFIED-ROADMAP.md` now links all 155 non-`HistoryTest/` Markdown files, kept true by the new `scripts/master-roadmap-check.py` (sixth check of `scripts/docs-tests.py`); `V1_NEXUS_API_ENDPOINTS` lists the registered `/v1/nexus/datasets/unlearn` route (81 entries); the `OldDeprecated_*Spec.md` "Distillation & Calibration" mislabel got a `UNX-DOC-12` correction banner.
- Remote-model records (2026-11-26): `subject.location` + provider-declared trust ceiling (`nexus_detect::record`), `compat::remote_part_ids`, and the composite store refusing required remote components (`nexus_ollama::composite_v21`) — `UNX-DET-16`'s done-when; offline hiding of remote entries stays open for the runtime list routes.
- Lockfile advisory/KEV/secret scan (2026-11-26): `scripts/advisory-scan.py` (`UNX-SEC-11`) over all nine lockfiles (795 packages, cached); run log `docs/qa/advisory-scan-log.md`; first run triaged `glib 0.18.5` (accepted risk) and `picomatch 4.0.7` (withdrawn); KEV snapshot refresh needs a networked machine (--refresh-kev).
- Performance budgets (2026-11-26, partly done): `registry/unx-perf-budgets.json` + `perf_budgets.rs` harness (`UNX-QA-07`); budgets provisional until the first measurement on a toolchain machine, then set with 3x headroom and `measured_at` filled.
- Production export mapping (2026-11-26): `registry/unx-production-export.json` (`UNX-TAX-12`) maps every production entry to the Hub's four relation values or none (17 entries, 8-case stdlib suite); the Rust loader comes with the exporter.
- Capability status transitions (2026-11-26): `nexus_detect::capability_status` (`UNX-TAX-10`) - per-task ledger with declared trust and probe verification as separate fields, evidence per state, probe failure moves a capability out of `available`, backend-version/digest/policy invalidation events; 8 tests, one per transition; runtime probe-runner wiring open for the N3 line.
- Image-ecosystem tables (2026-11-26): `registry/unx-image-ecosystems.json` + `nexus_detect::image_ecosystem` (`UNX-TAX-09`) map site types, ComfyUI folders and ModelSpec/kohya keys, validated against the role and base-group registries; Tag Record gained the `usage` block (trigger words, native resolution, prediction type, recommended settings, each with its source); 6 Rust tests + 8-case stdlib suite.
- Mapping tables verified (2026-11-26): every `[K]` on page 03 is now `[L]` with sources and dates (`UNX-TAX-05` done) - `dora` via PEFT `use_dora` + Civitai type, section 10.3 re-checked row by row from the four primary sources, Civitai base-model field mapped to `base:`; OneTrainer `PeftType` citation corrected to PEFT `PeftType` + kohya `networks/` (OneTrainer has no such enum).
- Task-to-roles table (2026-11-26): `registry/unx-task-roles.json` + `crates/nexus-detect/src/task_roles.rs` (`UNX-TAX-11`) encode all 19 capability rows of page 03 section 9.2 with alternative role-set groups; `missing_parts` makes `incomplete` name the missing part, unknown capabilities fail closed, role ids validated against the role registry (4 Rust tests + 6-case stdlib suite `tests/test_unx_task_roles.py`).
- Proxy offline enforcement (2026-11-26): `crates/nexus-proxy/src/offline.rs` + `routes/offline.rs` (`UNX-SEC-13` P1 scope) enforce the offline switch against every proxy outbound connection - loopback-only gate before request construction on ten call sites, HTTP 503 + saturating blocked counter + `offline.blocked` events, `GET`/`POST /nexus/offline` with the runtime's field names, MCP discovery skipped at startup (5 tests + Python oracle vs the std IP parser). The P3 helper-backend sweep stays open.
- Hub tag mapping & registry conformance (2026-11-26): `crates/nexus-detect/src/hub_tags.rs` (`UNX-TAX-08`) maps all nine Hub tag types per page 03 §10.4 (task gating on the pinned registry, `lib:`/`lang:`/`trained-on:`/`license:` derived tags, the `other` split, deploy/region source tags, buckets ignored, unknown types as source tags; 5 tests + Python oracle) and `registry/unx-license-flags.json` gained `arch:sd1` + `arch:sdxl` so the corpus is fully covered (`UNX-TAX-04`, now `29` arch ids).
- Security event log & register reconciliation (2026-11-26): `crates/nexus-runtime/src/security_events.rs` (`UNX-SEC-10`/`UNX-SR-17`) logs refusals, integrity failures, policy blocks, backend crashes and exposure changes with a std-only RFC 3339 formatter, strict id charsets, `display_safe` details, a 512-event ring and an optional 16 MiB-capped JSONL sink (6 tests + Python oracle; wired at server startup and six route refusal points). The page 09 register now carries source-done markers for 13 implemented-but-unmarked P1 tasks (`UNX-SEC-12`, `UNX-DET-09/12/13/15/17`, `UNX-FMT-06/07/08/15`, `UNX-TAX-06`, `UNX-API-02`); no log viewer route yet.
- Licence aggregator (2026-11-26): `crates/nexus-detect/src/license_aggregate.rs` (`UNX-SEC-09`) parses SPDX expressions (`AND`/`OR`/`WITH`, parentheses, `LicenseRef-*`, `+` suffixes), maps every part through the licence flag table, keeps the expression as evidence and takes the most-restrictive flag union on the page 03 vocabulary; `aggregate_components` is the `UNX-CMP-06` groundwork; the Tag Record writer routes non-single-id licences through it (9 tests + Python oracle against the real registry). No legal advice: it states the most restrictive reading.
- Paged-attention execution kernel (2026-11-26): `crates/nexus-runtime/src/paged_attention_kernel.rs` (`PA-02`) specifies the lane-blocked SIMD execution shape - flat gather workspace, per-lane accumulation chains, stabilized softmax, per-lane V output chains - with a proven bit-exactness contract to the `PA-01` reference for any lane width 1..=64 (5 tests + Python oracle; masking by non-gather). The `DL-01` rehearsal now decodes through it. Portable source only; explicit AVX2/NEON paths and the measured `N3` exit gate stay open.
- Decode-loop rehearsal (2026-11-26): `crates/nexus-runtime/src/decode_loop.rs` composes `BatchScheduler` (`CB-01`) + `PagedKvCache` (`PKV-01`) + the `paged_attention` reference kernel (`PA-01`) into one deterministic rehearsal loop - prompt seeding at the cache's own positions, per-step decode through the reference kernel, recompute preemption whose tight-pool and roomy-pool token streams are identical, honest `incomplete` reporting at the step cap (4 tests + 1 scheduler test + full-stack Python oracle). Still no model behind it; the real decode-path wiring and the measured `N3` exit gate stay open.
- Build automation, continuous batching & paged attention (2026-11-26): `scripts/build-all.py` (+ `make build-all`, `scripts/windows/build-all.cmd`, [`docs/commands/build-all.md`](docs/commands/build-all.md)) builds all five release binaries, the NEXUS Desktop installers and a SHA-256 `dist/BUILD-MANIFEST.json`, mirroring the release/desktop workflows (lockfile-only, no shell, no env overrides; dry-run plans without building); `crates/nexus-runtime/src/batch.rs` ships the deterministic `CB-01` continuous-batching scheduler over `PagedKvCache` (watermark-gated FIFO admission, one decode per sequence per step, recompute preemption with FIFO/priority victims, 10 tests + Python oracle, `service()`/`retire()`/`ensure_decode_headroom()` accessors for external decoders); `crates/nexus-runtime/src/paged_attention.rs` ships the `PA-01` reference kernel semantics (bounds-checked block-table gather, `seq_len` masking, stabilized softmax, fork-prefix equivalence, 9 tests + Python oracle). All three are library slices behind the rehearsal; the real decode-path wiring and the measured `N3` exit gate stay open.
- Paged KV cache & tagger accuracy cross-check (2026-11-26): `crates/nexus-runtime/src/paged_kv.rs` ships the `N3` paged-attention block manager (fail-closed caps, COW tail sharing, prefix forking, deterministic free list, 7 unit tests) - allocator slice, seeded by the decode-loop rehearsal; `scripts/unx-qa02-evaluate.py` + [`docs/qa/unx-tagger-accuracy.md`](docs/qa/unx-tagger-accuracy.md) mirror the engine tagger over the 28 pinned fixtures with the `rule_pack_v1.rs` expectations (all four page 04 section 12 targets at 100 % in the mirror, unknown rates per family, evidence level stated).
- Assisted generation package (2026-11-26): `AG-01` prompt-lookup drafter + `AG-02` `POST /v1/nexus/speculative/preview` analytic replay in `crates/nexus-runtime/src/speculative.rs` + `server.rs` (endpoint catalog now 82); `AG-03` composite component roles (`backbone|draft|adapter|mm-projector|tokenizer|data`, fail-closed write, informational verify findings); `AG-04` `draft-head` registry feature + Medusa structural rule with a **Draft head** badge in Models; `UNX-P7` recurrent-state study in the fidelity harness (8-bit PASS, ternary honest FAIL) with goldens spliced and 20 harness tests. N3 progress note added to `NXLLM-ROADMAP.md`.
- Cogentic proof-discovery harness (2026-11-26): `CG-01` kernel in `crates/nexus-runtime/src/cogentic.rs` after arXiv:2609.40324 §2 (directions, briefings, dual adversarial verdicts, receipted verified ledger, exclusions, process advisor) exposed as `POST /v1/nexus/cogentic` (catalog `83`) with the desktop Research view + `cogenticAct` bridge method and the preview kernel mirror; honesty contract: orchestrates, does not prove, no model calls, offline-safe. Feature page `docs/features/nexus-cogentic.md`.

---

## What is already in place (do not redo)

### Build & CI
- Rust workspace includes the original crates plus `nexus-ollama` and `nexus-runtime` alongside standalone `deprecated/nexus-desktop/src-tauri` and `deprecated/desktop-rust` (each its own Cargo workspace); NEXUS Desktop lives in `claude-ui/` and `claude-rust/`; Node workspaces are `packages/*`, `benchmarks/*` and `deprecated/nexus-desktop` (MCP gateway, CLI, deprecated Studio and benchmark runner); Python Track 2/compiler prototypes remain alongside native code.
- `.github/workflows/ci.yml` — Rust build/unit tests (`--workspace` + the deprecated desktop crates under `deprecated/`), a `desktop` job for NEXUS Desktop (`claude-ui` typecheck and tests, `claude-rust` script tests, `cargo test --locked -p claude-rust-core`), deprecated Electron tests in the `js` and `windows-build` jobs, TypeScript build/tests + `verify-fourth-mode-checklist.py`, suite validation, live Rust↔Gateway + Tier 5 checks, container smoke, and a 4-tier E2E matrix with JSON report artifacts.
- `.github/workflows/release.yml` — multi-OS binaries (`nexus-proxy`, `nexus-runtime`, `nexus-ollama`, `nexus-ir`, `nexus-ternary`) + GitHub release on `v*` tags.
- `rust-toolchain.toml`, `npm` lockfile, pinned `.venv` requirements.

### Developer experience
- `scripts/setup-dev.sh` — one command: version checks, npm ci/build,
  `.venv` + Track 2 deps, suite validation.
- `scripts/run-proxy.sh` — proxy launcher (mock or real Ollama).
- `Makefile` — `install build release proxy mock-proxy test test-rust test-js
  validate e2e e2e-tier1..4 e2e-report fmt lint audit docker-build docker-run`.
  `make desktop-test` runs the NEXUS Desktop script tests (`claude-ui`, `claude-rust`), `make desktop` builds `claude-ui` and runs the
  `claude-rust` app, and `make desktop-deprecated-test` runs the deprecated Electron tests.
- Portable E2E harness paths (`NEXUS_E2E_SCRATCH`, dynamic `REPO_ROOT`); no per-machine path edit should be required.

### Release assets
- `Dockerfile` (multi-stage, non-root, healthcheck) + `docker-compose.yml`
  (proxy and optional Ollama profile).
- `LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, issue/PR templates.
- `docs/RELEASE-VALIDATION.md` — the ordered M5–M8 runbook.
- `docs/track2/` — pipeline overview, weight compiler spec, and Fourth Mode / Safeguards architecture.
- Root `README.md`, `registry/README.md`, user guides, feature/command/configuration docs index.

---

## Current verified baseline (2026-12-02)

### Fresh Windows-host archived runs (`2026-12-02`, verified via `python scripts/history_test.py verify --base origin/main`: `1,101` runs checked, `0` problem groups)
- **4-Tier Opaque-Box E2E (`python tests/e2e/run_e2e.py --all`)**: **231/234 passed** (`22/22` Tier 3, `12/12` Tier 4; `HistoryTest/runs/2026-12-02_204405Z_e2e_4eb55d3`). The only 3 failures are static `F-20` doc/header/regex linter checks: `T1-F20-02` (`docs/features/*.md` CWE tags), `T1-F20-04` (header tag in `crates/nexus-swarm/examples/directory_seeds.rs`), and `T2-F20-01` (regex match in `crates/nexus-runtime/src/adapter_generations.rs`).
- **Tier 5 Security Adversarial Suite (`python tests/security/run_tier5.py`)**: **PASS** (`HistoryTest/runs/2026-12-02_204705Z_security-tier5_4eb55d3`).
- **Live Rust Proxy ↔ Node MCP Gateway Bridge (`node tests/security/run_gateway_proxy_integration.mjs`)**: **11/11 PASS** (`HistoryTest/runs/2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3`), covering stdio discovery/calls, operator policy enforcement (`NEXUS_MCP_TOOL_POLICIES`), `#/` `$ref`/composition/RE2 validation, timeout/cancellation, redaction, and single calls + workflows.
- **NEXUS Desktop — `claude-rust-core` (`cargo test --locked --manifest-path claude-rust/Cargo.toml -p claude-rust-core`)**: **13/13 PASS** (`HistoryTest/runs/2026-12-02_204818Z_claude-rust_4eb55d3`).
- **NEXUS Desktop — `claude-ui` (`npm.cmd --prefix claude-ui test`)**: **242 passed, 1 skipped, 0 failed** (`HistoryTest/runs/2026-12-02_205239Z_claude-ui_4eb55d3`), complementing `MPX-5` click-through (`HistoryTest/runs/2026-12-02_071625Z_claude-ui-mpx-click_7e32dab/RUN.md`).
- **`nexus-runtime` Windows `SWP-B6` fix (`cargo test -p nexus-runtime --lib voice_clone_worker`)**: **4/4 PASS** (`HistoryTest/runs/2026-12-02_205324Z_runtime_4eb55d3`) after fixing the Windows path separator in `crates/nexus-runtime/src/voice_clone_worker.rs:272` and adding the `#[cfg(unix)]`/`#[cfg(windows)]` test symlink guard in `crates/nexus-runtime/src/image_produce.rs:659-664`.
- **Active Claude handoff pointer (open modular tracks — do NOT close prematurely)**:
  - `MPX-6..13` (`docs/roadmap/MID-PROMPT-EXTENSIONS-PLAN.md`)
  - `NNS-8..13` (`docs/roadmap/NEURO-SYNAPTIC-PLAN.md`)
  - `OGEC-6c, 8..14` (`docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md`)
  - `SWM-10, 11, 13, 14, 16..19` (`docs/roadmap/PEER-SWARM-PLAN.md`)
  - `NT-08, 10, 14` (`docs/roadmap/NETWORK-TRAINING-ROADMAP.md`)

### Historical milestone baseline (2026-11-23 / 2026-11-24)
- **Rust workspace**: `cargo build --release --workspace` & `cargo test --workspace` (**231 passed, 4 WGPU hardware ignored**) + `deprecated/desktop-rust` (**12/12**) + `deprecated/nexus-desktop/src-tauri` (**2/2**).
- **Deprecated Desktop Surfaces & Public Registry**: `deprecated/nexus-desktop` Studio **34/34** + `deprecated/desktop-electron` **84/84** + `registry/` (`node scripts/generate-registry.mjs --check`: `20` MCP toolkits, `8` quorums).
- **After the move to `deprecated/` (measured 2026-11-24 in the cloud)**: NEXUS Desktop `claude-ui` **131/131** tests and a clean typecheck, `claude-rust` script tests **27/27**, `claude-rust-core` Cargo tests **155 + 12** pass; root `npm test` passes after `npm run build` (`mcp-gateway` **106**, `nexus-cli` **9**, `baseline-runner` **6**, `deprecated/nexus-desktop` **34**); deprecated Electron **84/84**; `cargo test` for `deprecated/desktop-rust` **12/12** and `deprecated/nexus-desktop/src-tauri` **2/2**; `scripts/coverage-audit.py --check` OK (`31` features, `33` routes, `13` CLI commands).
- **Track 2 & Fourth Mode**: `verify-fourth-mode-checklist.py` (now an honesty gate: 0 / 16,860 ticked, corrected 2026-11-29); Python unit tests (`test_gguf_reader.py` **12/12**, `test_compile_weights.py` **3/3**, `tests/test_*.py` **111/114** passed with **2 Windows + 1 opt-in WGPU tests skipped**).

## Remaining release-tag actions

1. **GitHub Actions on `main`**: Local Docker (`docker build`, `docker compose up --build`, `--profile p2p-ai` bearer secret, binary `--help`, Python imports) and `cargo audit` (`0` vulnerabilities across `279` crates, `1` allowed warning `RUSTSEC-2024-0436` on `paste 1.0.15`) passed on 2026-11-24 and are recorded in `docs/SECURITY-LOG.md` and `RELEASE_CHECKLIST.md`. GitHub Actions is currently disabled in repository settings (`enabled: false`); once enabled, verify all CI jobs pass on `main`.
2. **Native GUI Desktop packaging**: Build the signed NEXUS Desktop installers from `claude-rust/` with `.github/workflows/claude-desktop.yml` (see [`docs/commands/claude-rust.md`](docs/commands/claude-rust.md)). The deprecated apps in `deprecated/` are not shipped, so their packaging steps (`deprecated/desktop-rust/frontend` Vite bundle, `--features native-webview`, `npm --prefix deprecated/desktop-electron run dist`) are no longer release actions.
3. **Final tag commit**: Promote `[Unreleased]` to `[0.1.0]` in `docs/CHANGELOG.md`, tick final CI/Docker/audit/tag boxes in `RELEASE_CHECKLIST.md`, tag `v0.1.0`, and push to trigger `.github/workflows/release.yml`.

---

## Known constraints (read before triaging)

1. **Node 22.13+ is mandatory** (in the 23 line 23.4+): `packages/mcp-gateway` imports `node:sqlite`, and
   `packages/nexus-cli` uses its store. Node 20 fails at import; 22.5 to 22.12 and 23.0 to 23.3 have the module
   only behind a flag.
2. **Python deps must exist** — `numpy`, `scipy`, `safetensors`. The harness
   prefers `.venv/bin/python3`; `setup-dev.sh` creates it.
3. **E2E tests call `cargo metadata`** — the Rust toolchain must be installed even
   when running the suite against prebuilt binaries.
4. **Track 2 now includes the full `nexus-runtime` inference server** — Tier 4 E2E validates compilation, IR inspection, and ternary kernels, while `crates/nexus-runtime` (`127.0.0.1:11436`) serves native Dense, MoE, DeepSeek MLA, Mamba/SSM, Hybrid, Vision, Diffusion, Audio, and TTS inference verified by archived real-model runs (plus the `2026-12-02` Windows `SWP-B6` fix run `HistoryTest/runs/2026-12-02_205324Z_runtime_4eb55d3`).
5. **WGPU falls back to CPU SIMD** on machines without an adapter. That is a
   supported path, not a skipped test.
6. **Authorization hardening is implemented and verified for single-owner NEXUS Engine:** executor risk derives from the server ToolCard (or conservative fallback), exact-name operator env grants gate write/destructive actions, and management routes require Bearer auth + loopback SSRF checks — verified by Tier 5 adversarial tests (`HistoryTest/runs/2026-12-02_204705Z_security-tier5_4eb55d3`, PASS) and live Rust↔Gateway integration (`HistoryTest/runs/2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3`, `11/11` PASS). Multi-tenant auth & key scoping are owned by the P2P-AI Go gateway per `ADR-031`/`ADR-038`.
7. **Track 1 bridge is implemented and verified live:** the authenticated Node MCP Gateway service (`11437`), Rust startup discovery/sync, single-tool dispatch, and workflow execution pass live end-to-end (`11/11` PASS in `HistoryTest/runs/2026-12-02_204811Z_proxy-gateway-bridge_4eb55d3`). Mock adapters require explicit opt-in, and Node Gateway SSE coverage passes.
8. **Tier 5 white-box adversarial suite passes (`HistoryTest/runs/2026-12-02_204705Z_security-tier5_4eb55d3`).** Remaining release-tag gates (clean-machine quick start, final `v0.1.0` tag `cargo-audit`, and GitHub Actions enablement) stay open in `docs/RELEASE-VALIDATION.md` Gate F/H and `RELEASE_CHECKLIST.md`.
9. **Do not infer CI success from a commit.** Confirm the latest `main` workflow run and all eight jobs (Rust, JS, validation, four E2E tiers, and container-smoke) have completed successfully. Earlier runs on the Antigravity branch were queued and are not proof that `main` is green.

---

## Key files

- `docs/RELEASE-VALIDATION.md` — the runbook
- `RELEASE_CHECKLIST.md` — public release gate
- `PROJECT.md` — feature inventory & milestones
- `tests/e2e/README.md` + `tests/e2e/run_e2e.py`
- `CLAUDE.md` — coding/security standards

Keep this handoff current after meaningful progress.


## 2026-12-23 Cross-project workflow and world-model planning

Added [Cross-Project Agent Workflows, World Models, and Research Directions](docs/research/cross-project-agent-workflows-and-world-models.md) and indexed it in the master roadmap. It defines the shared job/task/event/artifact/approval contract, security invariants, performance requirements, staged integration points for P2P, TandemForge, 9router, ARTEX, and optional NXDB storage, plus RSCode, connectome, and JEPA research tracks. These are plans, not verified integrations. Kairos-IDE was excluded from direct changes; stable Nexus Engine APIs are the only planned future connection. No implementation claim should be made until code, tests, and recorded runs prove it.
