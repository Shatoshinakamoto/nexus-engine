# NEXUS Engine — Agent Handoff Notes

**Last updated**: 2026-11-19
**Current branch**: `arena/e22220c2-nexus-engine` (PR #1; integration with latest `main`).

## Current status

| Milestone | Status |
|---|---|
| M1–M4 | ✅ DONE (per current project ledger) |
| M5 – E2E and release hardening | 🔄 IN PROGRESS; consult `docs/RELEASE-VALIDATION.md` |
| M6 – Native compiler, `.nexus` format and runtime | 🔄 IN PROGRESS; implementation present, real-model/build validation required |
| M7 – Middleware parity, vision and MCP bridge | ⏳ PLANNED / integration verification pending |
| M8 – Studio, benchmarks and docs integration | ⏳ PLANNED; Studio code and Electron shell exist, full integration verification pending |
| M9 – Adaptive device benchmark and target-rate tuner | ⏳ PLANNED (N9); requires runnable inference and repeated trials |
| M10 – Persistent feasibility research loop | ⏳ PLANNED (N10); revisit as algorithms, models and hardware evolve |

Electron feature IDs are F-29–F-31 because the integrated `main` uses F-21–F-28 for compiler/runtime, middleware parity, Studio, benchmarks and documentation. Keep both desktop surfaces; do not reuse those IDs.

**Verification caution:** the current sandbox lacks Cargo and Docker. Source code, authored tests, synthetic fixtures, and successful local Node tests are distinct evidence levels. Do not report production readiness, broad model compatibility, or performance guarantees until the respective release and real-checkpoint gates have run.

## Roadmap additions

- N9/M9 specifies the adaptive local benchmark tuner: target tok/s, device/model profiling, bounded repeated trials, quality/resource constraints, measured recommendations and honest infeasibility reporting. It is planned, not implemented.
- The 600B at 100 tok/s example is a feasibility test, not a speed commitment. Begin with supported small/medium models; only validate very large and MoE cases once runtime and hardware support exist.
- N10/M10 keeps the long-term large-model/low-resource goal alive. Review it each major milestone/release-planning cycle, date evidence, retain failed hypotheses and refresh experiments when model, algorithm, compiler or hardware advances shift assumptions. “Not feasible today” is not “never.”

---

## What is already in place (do not redo)

### Build & CI
- Rust workspace now includes the original crates plus `nexus-ollama` and `nexus-runtime`; Node packages include the MCP gateway, CLI, Studio and benchmark runner; Python Track 2/compiler prototypes remain alongside native code.
- `.github/workflows/ci.yml` — Rust build/unit tests, TypeScript build/tests,
  suite validation, and a **4-tier E2E matrix** with JSON report artifacts.
- `.github/workflows/release.yml` — multi-OS binaries + GitHub release on `v*` tags.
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
- `docs/RELEASE-VALIDATION.md` — the ordered M5 runbook.
- `docs/track2/` — pipeline overview + weight compiler specification.
- Root `README.md`, user guides, feature/command/configuration docs index.

---

## Exact next actions

### Near-term product roadmap addition (planned, not implemented)

- N9 / M9 specifies the adaptive local benchmark tuner: user-selected output
  tok/s target, device/model profiling, bounded repeated trials, quality/resource
  constraints, measured recommendations, and honest infeasibility reporting.
- Do not implement the UI as if it can tune performance until a real inference
  backend can run models and emit reproducible generation-quality metrics.
- The 600B at 100 tok/s example is a feasibility test, not a speed commitment.
  Start with working small/medium models, then validate on genuinely large/MoE
  cases when those runtimes and hardware are available.
- N10 / M10 keeps the broader large-model/low-resource goal alive: re-review it at
  major milestones and release planning, date the evidence, retain failed ideas,
  and refresh experiments when relevant model, compiler, algorithm or hardware
  advances change the assumptions. “Not feasible today” is not “never.”

### 1. Bootstrap (one command)

```bash
bash scripts/setup-dev.sh
```

### 2. Validate the contract

```bash
python3 tests/e2e/run_e2e.py --validate-suite
```

Expected: `[VALIDATION PASSED] All 234 E2E tests and F-01..F-20 contracts verified.`

### 3. Build and unit-test

```bash
cargo build --release --workspace
cargo test --workspace
npm run build && npm test
```

### 4. Run M5

Fastest (one command, writes `e2e-reports/summary.md`):

```bash
bash scripts/release-check.sh
```

Or tier by tier:

```bash
mkdir -p e2e-reports
python3 tests/e2e/run_e2e.py --tier 1 --json-report e2e-reports/tier1.json
python3 tests/e2e/run_e2e.py --tier 2 --json-report e2e-reports/tier2.json
python3 tests/e2e/run_e2e.py --tier 3 --json-report e2e-reports/tier3.json
python3 tests/e2e/run_e2e.py --tier 4 --json-report e2e-reports/tier4.json
```

Triage with `docs/RELEASE-VALIDATION.md` §3 (reproduce one test, `--keep-scratch`,
inspect DB/logs, fix the implementation — not the test).

### 5. Complete the live MCP bridge (release blocker)

- [ ] Choose and document the supported gateway lifecycle: embedded Node host or a separate loopback HTTP service.
- [ ] Load a static, operator-owned server configuration; do not expose remote arbitrary command/URL registration.
- [ ] Keep server/tool allow-lists deny-by-default and require authenticated requests across any process boundary.
- [ ] Wire Rust `/nexus/tools/execute` to the gateway with bounded timeouts, request/response size limits, cancellation, and explicit upstream failure responses.
- [ ] Ensure mock adapters are opt-in/test-only and cannot report simulated writes/deletes as real operations.
- [ ] Add integration tests for stdio/SSE discovery, tool calls, credential forwarding, output redaction, disconnects, and failures.

### 6. Complete Tier 5 adversarial hardening

- [ ] Implement a separate Tier 5 runner as required by `PROJECT.md` M5 Phase 2.
- [ ] Cover the Gate H cases in `docs/RELEASE-VALIDATION.md`.
- [ ] Record reproducible reports and link every finding to a fix or accepted-risk decision.

### 7. Close the loop

- [ ] Mark M5 **DONE** in `PROJECT.md` only after all M5 phases pass.
- [ ] Replace the readiness text in `TEST_READY.md` with real counts + report paths for Tiers 1–5.
- [ ] Add the `0.1.0` entry to `docs/CHANGELOG.md`.
- [ ] Tick every box in `RELEASE_CHECKLIST.md`.
- [ ] Refresh this `HANDOFF.md`.
- [ ] Tag `v0.1.0` only after CI and release gates pass (triggers `release.yml`).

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
6. **Authorization policy gap:** the Rust tool executor currently accepts side-effect/approval flags from request payloads. Before live execution, derive risk from trusted ToolCards and require server-side write/destructive policy; caller fields must never grant privileges or downgrade risk.
7. **Track 1 integration gap:** the Rust `/nexus/tools/execute` route still uses deterministic mock/local adapters for non-virtual tools; the TypeScript MCP Gateway is an embeddable library and is not yet hosted/bridged into the Rust proxy. Complete and test that bridge before advertising end-to-end live MCP execution.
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
