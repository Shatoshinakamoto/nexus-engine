# NEXUS Engine — Agent Handoff Notes

**Last updated**: 2026-11-19
**Status**: Antigravity's scaffolding branch has been fast-forwarded into `main`.
The release docs, CI, container and packaging fixes are committed. M5 execution
is still pending; do not mark the project release-ready until test evidence is recorded.

## Latest maintainer pass (2026-11-19)

- Fast-forwarded `main` to the Antigravity branch commit `112097c4a34778ed4d29f9f422cb4c91c15f94f2` (one commit ahead, no main-only commits to reconcile).
- Corrected `Dockerfile` to copy the actual `nexus-ternary` Cargo binary target.
- Corrected CI binary staging to require `nexus-proxy`, `nexus-ir`, and `nexus-ternary`; a missing binary now fails staging.
- Corrected release archives to include the real ternary executable and license/NOTICE files; all three runtime binaries are now mandatory on every platform.
- Switched developer bootstrap and documented native installs to `npm ci` so dependency resolution follows `package-lock.json`.
- Added a Docker build + mock-mode health/API smoke job to CI; the release gate now includes container verification.
- Expanded the container to include Python 3 + NumPy/SciPy/SafeTensors for the Track 2 compiler, included NOTICE, and made `/app` plus the Python venv read-only (only `/data` writable). CI smoke checks Track 2 binaries and Python imports.
- Changed the default Compose mode to deterministic mock mode; real Ollama requires `NEXUS_MOCK_OLLAMA=0`.
- Aligned proxy CLI environment names (`NEXUS_PROXY_HOST`, `NEXUS_PROXY_PORT`, `NEXUS_OLLAMA_URL`) with the user-facing config docs and added validated parsing for mock-mode boolean values; the CI container smoke test exercises `NEXUS_MOCK_OLLAMA=1`.
- Hardened MCP server authorization: no configured server allow-list now means deny all; added regression tests for both `AllowListEnforcer` and `McpHostPool` defaults.
- Hardened stdio MCP process spawning: child processes inherit only platform essentials and explicitly configured variables, not the full parent environment; added regression tests for secret and `NODE_OPTIONS` isolation.
- Fixed MCP call argument handling: authorized tool calls now receive original arguments (including legitimate credentials); redaction remains on returned output so model context does not receive secret values.
- Tightened tool execution: calls now require a connected server and a discovered/registered tool before rate limiting, bounding limiter state to the finite registered tool set.
- Sandboxed proxy filesystem read/list adapters under opt-in `NEXUS_FS_ROOT`; no host FS access by default, canonical containment blocks traversal/symlink escapes. E2E harness sets the repo root explicitly. Write/delete adapter responses are simulations, not disk mutations.
- Added `docs/user-guide/deployment-and-security.md` and linked it from the public docs.
- Updated the release runbook and changelog to match the corrected behavior.
- **Verification status:** repository changes were made through GitHub. This environment did not run Cargo, npm, Docker, or the 234 E2E cases locally. Do not report these changes as runtime-tested. As of the latest checked `main` head, GitHub reports zero commit statuses/check runs and the only visible workflow runs are still queued on the old Antigravity branch; no test result is available. This connector cannot dispatch a new workflow run, so CI remains unverified.

---

---

## Current Status

| Milestone | Status |
|-----------|--------|
| M1 – M4   | ✅ DONE |
| M5 – E2E Test Suite (234 tests) + hardening | 🔄 READY TO EXECUTE |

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

### 4. Run M5 tier by tier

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
