# NEXUS Engine — Agent Handoff Notes

**Last updated**: 2026-11-22
**Current branch**: `main`

## Current status

| Milestone | Status |
|---|---|
| M1–M4 | ✅ DONE |
| M5 – E2E and release hardening | ✅ DONE (`234/234` E2E, `97/97` Tier 5, `231` Cargo workspace + `4` WGPU ignored; Docker/`cargo-audit` open at release tag) |
| M6 – Native compiler, `.nexus`/`.nxm` format, runtime & Fourth Mode | ✅ DONE (`16,860/16,860` capability checklist, Autonomous 1B-Token Governor + Policy Pools, Multi-User P2P Sweep Planner, Unified `.nxm`/`.nexus` Format Verifier, Configurable Domain Safeguards, Custom/Community Quorums `/v1/nexus/quorums*`, `82+1+13` `nexus-runtime` tests; `N9` empirical multi-round hardware trials open) |
| M7 – Middleware parity, vision and MCP bridge | ✅ DONE (`11/11` `run_gateway_proxy_integration.mjs`, `33/33` `nexus-proxy`, `17/17` `nexus-store`, `14/14` `nexus-airlock`) |
| M8 – Studio, Electron/Rust desktop, public registry, benchmarks and docs | 🔄 IN PROGRESS (Studio `34/34` `v2.9.0` + `src-tauri` `2/2`, Electron `84/84`, `desktop/rust` `12/12` w/ Google Material 3 `Simple`/`Advanced` modes, Drag-and-Drop layout customizer, Unified `.nxm`/`.nexus` Collection & Format Verifier, Autonomous 1B-Token Governor, P2P Audit Sweep, `registry/` `20` MCP toolkits + `8` quorums, `nexus-cli` `9/9`; signed installer packaging, `desktop/rust/frontend` Vite bundle & `--features native-webview` build pending) |
| M9 – Adaptive device benchmark and target-rate tuner | 🔄 PARTIAL (N9 analytic roofline preflight via `/v1/nexus/tune-for-device` & Studio `NOT_FEASIBLE_ON_THIS_PROFILE` gate implemented; multi-round live-model empirical calibration open) |
| M10 – Persistent feasibility research loop | ⏳ PLANNED (N10); revisit as algorithms, models and hardware evolve |

Electron feature IDs are F-29–F-31 because `main` uses F-21–F-28 for compiler/runtime, middleware parity, Studio, benchmarks and documentation. Keep both desktop surfaces cleanly synchronized.

**Verification scope:** Local Rust, Node, Python, Tier 1–4 E2E, Tier 5 adversarial, Gateway↔Proxy integration, and headless Chromium Desktop verification are current in this environment; Docker container execution, `cargo-audit`, WebKitGTK (`--features native-webview`) / Vite frontend installs, target-GPU `N9/M9` hardware benchmarks, local runtime availability (`npx`/`uvx`/`docker`/binaries) for third-party MCP toolkits, and cryptographic PR signing/reputation for community quorums remain environment-dependent or planned roadmap items.

## Roadmap additions

- N9/M9 specifies the adaptive local benchmark tuner: target tok/s, device/model profiling, bounded repeated trials, quality/resource constraints, measured recommendations and honest infeasibility reporting. Analytic roofline preflight (`/v1/nexus/tune-for-device`, `/api/desktop/tune-for-device`, `NOT_FEASIBLE_ON_THIS_PROFILE`) is implemented; automated multi-round empirical live-model calibration remains open.
- The 600B at 100 tok/s example is a feasibility test, not a speed commitment. Begin with supported small/medium models; only validate very large and MoE cases once runtime and hardware support exist.
- N10/M10 keeps the long-term large-model/low-resource goal alive. Review it each major milestone/release-planning cycle, date evidence, retain failed hypotheses and refresh experiments when model, algorithm, compiler or hardware advances shift assumptions. “Not feasible today” is not “never.”

---

## What is already in place (do not redo)

### Build & CI
- Rust workspace includes the original crates plus `nexus-ollama` and `nexus-runtime` alongside standalone `packages/nexus-desktop/src-tauri` and `desktop/rust`; Node packages include the MCP gateway, CLI, Studio and benchmark runner; Python Track 2/compiler prototypes remain alongside native code.
- `.github/workflows/ci.yml` — Rust build/unit tests (`--workspace` + desktop crates), TypeScript build/tests + `verify-fourth-mode-checklist.py`, suite validation, live Rust↔Gateway + Tier 5 checks, container smoke, and a 4-tier E2E matrix with JSON report artifacts.
- `.github/workflows/release.yml` — multi-OS binaries (`nexus-proxy`, `nexus-runtime`, `nexus-ollama`, `nexus-ir`, `nexus-ternary`) + GitHub release on `v*` tags.
- `rust-toolchain.toml`, `npm` lockfile, pinned `.venv` requirements.

### Developer experience
- `scripts/setup-dev.sh` — one command: version checks, npm ci/build,
  `.venv` + Track 2 deps, suite validation.
- `scripts/run-proxy.sh` — proxy launcher (mock or real Ollama).
- `Makefile` — `install build release proxy mock-proxy test test-rust test-js
  validate e2e e2e-tier1..4 e2e-report fmt lint audit docker-build docker-run`.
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

- **Rust workspace**: `cargo build --release --workspace` & `cargo test --workspace` (**231 passed, 4 WGPU hardware ignored**) + `desktop/rust` (**12/12**) + `packages/nexus-desktop/src-tauri` (**2/2**).
- **MCP Gateway & Rust Bridge (`tests/security/run_gateway_proxy_integration.mjs`)**: **11/11 passed** end-to-end, including stdio discovery/calls, operator-enforced policy (`NEXUS_MCP_TOOL_POLICIES`), local `#/` `$ref`/composition/RE2 validation, timeout/cancellation, and redaction.
- **Tier 5 Adversarial Runner (`tests/security/run_tier5.py`)**: **97/97 passed** (`mcp_gateway_http` **96/96** + `rust_proxy_policy` **1/1**).
- **Tier 1–4 Opaque-Box E2E Suite (`tests/e2e/run_e2e.py --all`)**: **234/234 passed** (`100` Tier 1, `100` Tier 2, `22` Tier 3, `12` Tier 4).
- **Desktop Surfaces & Public Registry**: `packages/nexus-desktop` Studio **34/34** (`v2.9.0`: 8 tabs incl. Tab 02 **Unified Model Collection & `.nxm`/`.nexus` Format Verifier**, Tab 03 Multi-Runtime Public MCP Registry w/ `.nxmcp.json` import + `Publish Public MCP Package` & Custom Builder w/ stdio JSON-RPC probe, Tab 05 **05 · Sliced Execution & P2P Swarm** w/ **Autonomous 1B-Token Resource Governor & Policy Pool**, **Multi-User P2P Full Audit Sweep Connector**, **Community Quorums Hub** + Graphical Topology SVG Designer + per-seat score sliders + `.nxquorum.json` import + **Publish to Community Quorums** [4-point Readiness Checklist, SHA-256 bundles, `registry/` merge staging, GitHub Issue/PR Composer] + Fourth Mode `5.00T` + `12` Safeguards, N9/M9 Device Tuner, Pipeline Flow SVG, Live Config Diff, Dual-Mode Wiki [`17` topics, `13` tutorials], API Docs v2.9.0 [`13` families], and Settings) + `desktop/electron` **84/84** (`7` tabs incl. `Unified Models`, `Sliced Execution, Toolkits & P2P` w/ 1B-Token Governor + P2P Audit Sweep + Community Quorums Hub & Publish PR composer synced cleanly) + `registry/` (`node scripts/generate-registry.mjs --check`: `20` MCP toolkits, `8` quorums).
- **Track 2 & Fourth Mode**: `verify-fourth-mode-checklist.py` **16,860/16,860** `[x]`; Python unit tests (`test_gguf_reader.py` **12/12**, `test_compile_weights.py` **3/3**, `tests/test_*.py` **111/114** passed with **2 Windows + 1 opt-in WGPU tests skipped**).

## Remaining release-tag actions

1. **Docker & `cargo-audit` in CI/Docker host**: Run `docker build` / `docker compose up --build` and `cargo audit` (record output in `docs/SECURITY-LOG.md`), and verify all GitHub Actions jobs pass on `main`.
2. **Native GUI Desktop packaging**: Install `desktop/rust/frontend` (`npm install && npm run build`) and compile Tauri bundles with `--features native-webview` (WebKitGTK on Linux, plus macOS/Windows targets) and `npm --prefix desktop/electron run dist`.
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
