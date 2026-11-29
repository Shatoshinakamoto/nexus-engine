# NEXUS Engine — Agent Handoff Notes

**Last updated**: 2026-11-26
**Current branch**: `arena/be4b149c-nexus-engine`

## Current status

| Milestone | Status |
|---|---|
| M1–M4 | ✅ DONE |
| M5 – E2E and release hardening | ✅ DONE (`234/234` E2E, `97/97` Tier 5, `231` Cargo workspace + `4` WGPU ignored; Docker/`cargo-audit` open at release tag) |
| M6 – Native compiler, `.nexus`/`.nxm` format, runtime & Fourth Mode | ✅ DONE (Fourth Mode capability catalogue (0 / 16,860 independently verified, corrected 2026-11-29 in docs/qa/mock-audit-2026-11-29.md), Autonomous 1B-Token Governor + Policy Pools, Multi-User P2P Sweep Planner, Unified `.nxm`/`.nexus` Format Verifier, Configurable Domain Safeguards, Custom/Community Quorums `/v1/nexus/quorums*`, `82+1+13` `nexus-runtime` tests; `N9` empirical multi-round hardware trials open) |
| M7 – Middleware parity, vision and MCP bridge | ✅ DONE (`11/11` `run_gateway_proxy_integration.mjs`, `33/33` `nexus-proxy`, `17/17` `nexus-store`, `14/14` `nexus-airlock`) |
| M8 – Studio, Electron/Rust desktop, public registry, benchmarks and docs | 🔄 IN PROGRESS (Studio `34/34` `v2.9.0` + `src-tauri` `2/2`, Electron `84/84`, `desktop/rust` `12/12` w/ Google Material 3 `Simple`/`Advanced` modes, Drag-and-Drop layout customizer, Unified `.nxm`/`.nexus` Collection & Format Verifier, Autonomous 1B-Token Governor, P2P Audit Sweep, `registry/` `20` MCP toolkits + `8` quorums, `nexus-cli` `9/9`; signed installer packaging, `desktop/rust/frontend` Vite bundle & `--features native-webview` build pending). These counts were measured before 2026-11-24, when Studio, Electron and `desktop/rust` moved to `deprecated/`. |
| M9 – Adaptive device benchmark and target-rate tuner | 🔄 PARTIAL (N9 analytic roofline preflight via `/v1/nexus/tune-for-device` & Studio `NOT_FEASIBLE_ON_THIS_PROFILE` gate implemented; multi-round live-model empirical calibration open) |
| M10 – Persistent feasibility research loop | ⏳ PLANNED (N10); revisit as algorithms, models and hardware evolve |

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

## Current verified baseline (2026-11-23)

- **Rust workspace**: `cargo build --release --workspace` & `cargo test --workspace` (**231 passed, 4 WGPU hardware ignored**) + `desktop/rust` (**12/12**) + `packages/nexus-desktop/src-tauri` (**2/2**). These folders are now `deprecated/desktop-rust` and `deprecated/nexus-desktop/src-tauri`.
- **MCP Gateway & Rust Bridge (`tests/security/run_gateway_proxy_integration.mjs`)**: **11/11 passed** end-to-end, including stdio discovery/calls, operator-enforced policy (`NEXUS_MCP_TOOL_POLICIES`), local `#/` `$ref`/composition/RE2 validation, timeout/cancellation, and redaction.
- **Tier 5 Adversarial Runner (`tests/security/run_tier5.py`)**: **97/97 passed** (`mcp_gateway_http` **96/96** + `rust_proxy_policy` **1/1**).
- **Tier 1–4 Opaque-Box E2E Suite (`tests/e2e/run_e2e.py --all`)**: **234/234 passed** (`100` Tier 1, `100` Tier 2, `22` Tier 3, `12` Tier 4).
- **Desktop Surfaces & Public Registry**: `packages/nexus-desktop` Studio **34/34** (`v2.9.0`: 8 tabs incl. Tab 02 **Unified Model Collection & `.nxm`/`.nexus` Format Verifier**, Tab 03 Multi-Runtime Public MCP Registry w/ `.nxmcp.json` import + `Publish Public MCP Package` & Custom Builder w/ stdio JSON-RPC probe, Tab 05 **05 · Sliced Execution & P2P Swarm** w/ **Autonomous 1B-Token Resource Governor & Policy Pool**, **Multi-User P2P Full Audit Sweep Connector**, **Community Quorums Hub** + Graphical Topology SVG Designer + per-seat score sliders + `.nxquorum.json` import + **Publish to Community Quorums** [4-point Readiness Checklist, SHA-256 bundles, `registry/` merge staging, GitHub Issue/PR Composer] + Fourth Mode `5.00T` + `12` Safeguards, N9/M9 Device Tuner, Pipeline Flow SVG, Live Config Diff, Dual-Mode Wiki [`17` topics, `13` tutorials], API Docs v2.9.0 [`13` families], and Settings) + `desktop/electron` **84/84** (`7` tabs incl. `Unified Models`, `Sliced Execution, Toolkits & P2P` w/ 1B-Token Governor + P2P Audit Sweep + Community Quorums Hub & Publish PR composer synced cleanly) + `registry/` (`node scripts/generate-registry.mjs --check`: `20` MCP toolkits, `8` quorums). These counts were measured at the old paths; Studio is now `deprecated/nexus-desktop` and Electron is now `deprecated/desktop-electron`.
- **After the move to `deprecated/` (measured 2026-11-24 in the cloud)**: NEXUS Desktop `claude-ui` **131/131** tests and a clean typecheck, `claude-rust` script tests **27/27**, `claude-rust-core` Cargo tests **155 + 12** pass; root `npm test` passes after `npm run build` (`mcp-gateway` **106**, `nexus-cli` **9**, `baseline-runner` **6**, `deprecated/nexus-desktop` **34**); deprecated Electron **84/84**; `cargo test` for `deprecated/desktop-rust` **12/12** and `deprecated/nexus-desktop/src-tauri` **2/2**; `scripts/coverage-audit.py --check` OK (`31` features, `33` routes, `13` CLI commands).
- **Track 2 & Fourth Mode**: `verify-fourth-mode-checklist.py` (now an honesty gate: 0 / 16,860 ticked, corrected 2026-11-29); Python unit tests (`test_gguf_reader.py` **12/12**, `test_compile_weights.py` **3/3**, `tests/test_*.py` **111/114** passed with **2 Windows + 1 opt-in WGPU tests skipped**).

## Remaining release-tag actions

1. **GitHub Actions on `main`**: Local Docker (`docker build`, `docker compose up --build`, `--profile p2p-ai` bearer secret, binary `--help`, Python imports) and `cargo audit` (`0` vulnerabilities across `279` crates, `1` allowed warning `RUSTSEC-2024-0436` on `paste 1.0.15`) passed on 2026-11-24 and are recorded in `docs/SECURITY-LOG.md` and `RELEASE_CHECKLIST.md`. GitHub Actions is currently disabled in repository settings (`enabled: false`); once enabled, verify all CI jobs pass on `main`.
2. **Native GUI Desktop packaging**: Build the signed NEXUS Desktop installers from `claude-rust/` with `.github/workflows/claude-desktop.yml` (see [`docs/commands/claude-rust.md`](docs/commands/claude-rust.md)). The deprecated apps in `deprecated/` are not shipped, so their packaging steps (`deprecated/desktop-rust/frontend` Vite bundle, `--features native-webview`, `npm --prefix deprecated/desktop-electron run dist`) are no longer release actions.
3. **Final tag commit**: Promote `[Unreleased]` to `[0.1.0]` in `docs/CHANGELOG.md`, tick final CI/Docker/audit/tag boxes in `RELEASE_CHECKLIST.md`, tag `v0.1.0`, and push to trigger `.github/workflows/release.yml`.

---

## Known constraints (read before triaging)

1. **Node 22.5+ is mandatory** — `node:sqlite` is imported directly by
   `packages/mcp-gateway` and `packages/nexus-cli`. Node 20 fails at import.
2. **Python deps must exist** — `numpy`, `scipy`, `safetensors`. The harness
   prefers `.venv/bin/python3`; `setup-dev.sh` creates it.
3. **E2E tests call `cargo metadata`** — the Rust toolchain must be installed even
   when running the suite against prebuilt binaries.
4. **Track 2 is not an inference server** — Tier 4 validates compilation,
   inspection, and kernels, not text generation.
5. **WGPU falls back to CPU SIMD** on machines without an adapter. That is a
   supported path, not a skipped test.
6. **Authorization hardening is partially implemented on this branch:** executor risk derives from the server ToolCard (or conservative fallback), and exact-name operator env grants gate write/destructive actions. The change is unverified until Rust tests and the adversarial runner execute; review whether environment-based grants meet the eventual deployment policy requirements.
7. **Track 1 bridge is implemented but unverified:** a separate authenticated Gateway service, Rust startup discovery/sync, and single-tool dispatch now exist. Run Rust compile/tests and live Rust↔Node integration for both single calls and workflows before claiming end-to-end support. Mock adapters require explicit opt-in. Rust-proxy-to-SSE integration tests remain incomplete; Node Gateway-level SSE coverage now passes.
8. **Tier 5 is still outstanding.** PROJECT.md M5 Phase 2 requires white-box adversarial hardening beyond the 234 Tier 1–4 tests. See Gate H in docs/RELEASE-VALIDATION.md and Gate 9 in RELEASE_CHECKLIST.md.
9. **Do not infer CI success from a commit.** Confirm the latest `main` workflow run and all eight jobs (Rust, JS, validation, four E2E tiers, and container-smoke) have completed successfully. Earlier runs on the Antigravity branch were queued and are not proof that `main` is green.

---

## Key files

- `docs/RELEASE-VALIDATION.md` — the runbook
- `RELEASE_CHECKLIST.md` — public release gate
- `PROJECT.md` — feature inventory & milestones
- `tests/e2e/README.md` + `tests/e2e/run_e2e.py`
- `CLAUDE.md` — coding/security standards

Keep this handoff current after meaningful progress.
