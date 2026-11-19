# NEXUS Engine — Agent Handoff Notes

**Last updated**: 2026-11-19
**Status**: Scaffolding is complete. The only remaining work is executing M5 and
fixing whatever the E2E suite surfaces.

---

## Current Status

| Milestone | Status |
|-----------|--------|
| M1 – M4   | ✅ DONE |
| M5 – E2E Test Suite (234 tests) + hardening | 🔄 READY TO EXECUTE |
| M6 – Desktop Command Center (`desktop/`) | ✅ DONE (68 node tests + coverage gate) |
| M7 – Model catalog + swarm topology editor | 🔄 IN PROGRESS (F-22, F-23 shipped; GGUF ingestion pending) |
| M8 – Adaptive device benchmark & target-rate tuner | ⏳ PLANNED (documented in N7; requires runnable inference + repeated hardware trials) |
| M9 – Persistent feasibility-research loop | ⏳ PLANNED (documented in N8; revisit as algorithms, models and hardware evolve) |

---

## What is already in place (do not redo)

### Build & CI
- Rust workspace (6 crates) + Node workspaces (3 packages) + Python Track 2 compiler.
- `.github/workflows/ci.yml` — Rust build/unit tests, TypeScript build/tests,
  suite validation, and a **4-tier E2E matrix** with JSON report artifacts.
- `.github/workflows/release.yml` — multi-OS binaries + GitHub release on `v*` tags.
- `rust-toolchain.toml`, `npm` lockfile, pinned `.venv` requirements.

### Developer experience
- `scripts/setup-dev.sh` — one command: version checks, npm install/build,
  `.venv` + Track 2 deps, suite validation.
- `scripts/run-proxy.sh` — proxy launcher (mock or real Ollama).
- `Makefile` — `install build release proxy mock-proxy test test-rust test-js
  validate e2e e2e-tier1..4 e2e-report fmt lint audit docker-build docker-run`.
- Portable E2E harness paths (`NEXUS_E2E_SCRATCH`, dynamic `REPO_ROOT`).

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

- N7 / M8 specifies the adaptive local benchmark tuner: user-selected output
  tok/s target, device/model profiling, bounded repeated trials, quality/resource
  constraints, measured recommendations, and honest infeasibility reporting.
- Do not implement the UI as if it can tune performance until a real inference
  backend can run models and emit reproducible generation-quality metrics.
- The 600B at 100 tok/s example is a feasibility test, not a speed commitment.
  Start with working small/medium models, then validate on genuinely large/MoE
  cases when those runtimes and hardware are available.
- N8 / M9 keeps the broader large-model/low-resource goal alive: re-review it at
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

### 5. Close the loop

- [ ] Mark M5 **DONE** in `PROJECT.md`
- [ ] Replace the readiness text in `TEST_READY.md` with real counts + report path
- [ ] Add the `0.1.0` entry to `docs/CHANGELOG.md`
- [ ] Tick every box in `RELEASE_CHECKLIST.md`
- [ ] Refresh this `HANDOFF.md`
- [ ] Tag `v0.1.0` (triggers `release.yml`)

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
6. **CI in this sandbox could not run** (GitHub Actions runs stayed queued), so
   the pipeline itself is unverified end-to-end. The first CI run is the first
   real check of the Rust build; treat its output as authoritative.

---

## Key files

- `docs/RELEASE-VALIDATION.md` — the runbook
- `RELEASE_CHECKLIST.md` — public release gate
- `PROJECT.md` — feature inventory & milestones
- `tests/e2e/README.md` + `tests/e2e/run_e2e.py`
- `CLAUDE.md` — coding/security standards

Keep this handoff current after meaningful progress.
