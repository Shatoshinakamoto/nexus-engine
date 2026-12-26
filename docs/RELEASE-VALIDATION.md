# Release Validation Runbook (M5)

This is the exact, ordered procedure for taking NEXUS Engine from "scaffolded"
to "public release ready". Every step is designed to be copy-pasteable.

> **Who this is for:** the engineer/agent completing Milestone 5. The
> scaffolding (build system, CI, docs, container, suite) is already in place.
> The remaining work is executing the suite, fixing real failures, and ticking
> the release checklist.

---

## 0. Environment requirements

| Tool | Minimum | Notes |
|---|---|---|
| Rust | 1.95 (`rust-version` in `Cargo.toml`) | Install [rustup](https://rustup.rs); it installs the release pinned in `rust-toolchain.toml` with `rustfmt` and `clippy` |
| Node.js | **22.13** (in the 23 line 23.4) | the gateway and the CLI use `node:sqlite`, which works without a flag from these versions on |
| Python | 3.10 | E2E runner + Track 2 compiler |
| Disk | ~4 GB | Rust debug/release target dir plus fixtures |

Bootstrap everything:

```bash
# nexus-database must lie beside nexus-engine: two crates use it by path
git clone https://github.com/Shatoshinakamoto/nexus-database.git
git clone https://github.com/Shatoshinakamoto/nexus-engine.git
cd nexus-engine
bash scripts/setup-dev.sh
```

`setup-dev.sh` verifies versions, installs npm workspaces, builds TypeScript,
creates `.venv` with `numpy`/`scipy`/`safetensors`, and runs suite validation.

---

## 1. Gate A — static contract validation (≈ 1 s, no binaries)

```bash
python3 tests/e2e/run_e2e.py --validate-suite
```

Expected tail:

```text
[VALIDATION PASSED] All 234 E2E tests and F-01..F-20 contracts verified.
```

If this fails, fix suite structure before building anything. Do not weaken the
AST checks or lower the tier thresholds. The setup/CI validation job also runs
these Track 2 Python smoke tests after installing the declared requirements:

```bash
python3 research/converter/test_gguf_reader.py
.venv/bin/python research/weight-compiler/test_compile_weights.py
```

The latter checks JSON and SafeTensors CLI inputs, report generation, optional
SVD/domain output, and rejection of NaN weights.

---

## 2. Gate B — compile and unit-test

```bash
cargo build --release --workspace
cargo test --workspace
npm run build && npm test
```

For a complete cross-platform, all-language run—including Rust, TypeScript,
Python, Tier 5, the real proxy↔Gateway bridge, and all four E2E tiers—use
`python scripts/validate-all.py`. On Windows 11, the same runner is launched by
`scripts/windows/run-all-validation.cmd`. If Ollama is running with the cached
`llama3.2:1b` tag, it also checks direct and middleware chat (including NDJSON
streaming), compiles the local Ollama model into `.nexus` with Q8_0 by default,
and prompts the converted model through both `nexus-runtime run` and its
Ollama-compatible HTTP/NDJSON server with marker/arithmetic checks. It never
pulls models. Large `.nexus` output is retained beside the
report but excluded from the shareable ZIP; the report includes its size and
SHA-256. The runner writes per-command logs, generated JSON reports, a summary,
and an attachable ZIP under `e2e-reports/validation/`. Use `--skip-e2e` for the
faster unit/contract pass, or `--skip-live-model` to omit the local model lane.
The narrower Rust + bridge bundle remains available as
`scripts/windows/run-rust-validation.cmd`; see `scripts/windows/README.md`.

Expected:

- six workspace crates compile without warnings,
- `cargo test --workspace` green (library unit tests, including ternary
  quantization and IR parsing properties),
- `npm test` green for `mcp-gateway`, `nexus-cli`, `baseline-runner` and the
  deprecated `deprecated/nexus-desktop` workspace.

Desktop apps. The default desktop app is NEXUS Desktop (`claude-ui/` and
`claude-rust/`, see [`features/claude-desktop.md`](features/claude-desktop.md)).
The older desktop apps moved to `deprecated/` on 2026-11-24 (see
[`../deprecated/README.md`](../deprecated/README.md)). They are not shipped, but
their tests still run:

```bash
npm run desktop:test              # NEXUS Desktop: claude-ui and claude-rust script tests
npm run desktop:deprecated:test   # deprecated Electron shell (deprecated/desktop-electron)
(cd claude-rust && cargo test --locked -p claude-rust-core)
cargo test --manifest-path deprecated/desktop-rust/Cargo.toml
cargo test --manifest-path deprecated/nexus-desktop/src-tauri/Cargo.toml
```

Measured on 2026-11-24 in the cloud after the move: `claude-ui` `131/131` tests
and a clean typecheck, `claude-rust` script tests `27/27`, `claude-rust-core`
Cargo tests `155` + `12` pass, deprecated Electron `84/84`,
`deprecated/desktop-rust` `12/12` and `deprecated/nexus-desktop/src-tauri` `2/2`.
`scripts/release-check.sh` runs the NEXUS Desktop tests as gate A3 and the
deprecated Electron tests as gate A3b.

Artifacts required by the E2E harness:

```text
target/release/nexus-proxy
target/release/nexus-ir
target/release/nexus-ternary
packages/nexus-cli/dist/index.js
packages/mcp-gateway/dist/index.js
benchmarks/baseline-runner/dist/index.js
.venv/bin/python3                   # preferred by the harness
```

Verify quickly:

```bash
./target/release/nexus-proxy --help
./target/release/nexus-ir --help
./target/release/nexus-ternary --help
node packages/nexus-cli/dist/index.js --help
```

---

## 3. Gate C — E2E tiers

Run tier by tier so failures are attributable, with JSON reports:

```bash
mkdir -p e2e-reports
python3 tests/e2e/run_e2e.py --tier 1 --json-report e2e-reports/tier1.json
python3 tests/e2e/run_e2e.py --tier 2 --json-report e2e-reports/tier2.json
python3 tests/e2e/run_e2e.py --tier 3 --json-report e2e-reports/tier3.json
python3 tests/e2e/run_e2e.py --tier 4 --json-report e2e-reports/tier4.json
```

Or all tiers at once:

```bash
python3 tests/e2e/run_e2e.py --all --json-report e2e-reports/all.json
```

### Triage loop

1. Read the first `[FAIL]` line: test id, tier, feature, exception.
2. Reproduce just that test: `--feature F-XX --tier N`.
3. Re-run with `--keep-scratch` and inspect
   `scratch/e2e_runs/<run_id>/<test_id>/`:
   - `nexus_state.db` — schema, rows, WAL mode
   - `*.log` — proxy stdout/stderr
   - synthetic `.gguf` / `.safetensors` fixtures
4. Fix the **implementation**, not the test. The tests are the contract.
5. Re-run the tier until 100%.

### Expected counts

| Tier | Tests |
|---|---|
| 1 | 100 |
| 2 | 100 |
| 3 | 22 |
| 4 | 12 |
| **Total** | **234** |

---

## 4. Gate D — CI on GitHub Actions

The workflow `.github/workflows/ci.yml` mirrors gates A–C:

- `rust` — fmt/clippy (informational), release build, unit tests (including the Cargo tests in `deprecated/desktop-rust` and `deprecated/nexus-desktop/src-tauri`), binary artifact
- `js` — Node 22 install, build, tests, CLI smoke test, deprecated Electron tests (`deprecated/desktop-electron`)
- `desktop`: NEXUS Desktop tests, `claude-ui` typecheck and tests, `claude-rust` script tests, `cargo test --locked -p claude-rust-core`
- `e2e-validate` — Python compile + suite validation
- `e2e` — matrix over tiers 1–4, each uploading `tierN.json` + `tierN.log`
- `container-smoke` — builds the dual-track image, starts it in mock mode, checks `/health` + `/api/tags`, both Track 2 binaries, and Python compiler imports

For this repository's current maintainer workflow, push commits to `main` and
inspect the resulting Actions run. The workflow also supports pull requests and
manual dispatch. Require the Rust, JS, NEXUS Desktop (`desktop`), validation, all four tier jobs, and container-smoke to be
green before tagging (the `release-gate` job checks the same list; `windows-build` is not in it, so check it by hand); do not treat a queued or cancelled run as a pass.

Release packaging: `.github/workflows/release.yml` builds Linux/macOS/Windows
binaries on tag `v*` and publishes a GitHub release with generated notes.
The NEXUS Desktop installers are built by `.github/workflows/claude-desktop.yml`
(see [`commands/claude-rust.md`](commands/claude-rust.md)). The deprecated
desktop apps are not packaged.

---

## 5. Gate E — container smoke test

```bash
./scripts/gen-container-token.sh
docker build --build-context nexus-database=../nexus-database -t nexus-engine:local .   # nexus-database lies beside this folder
docker run -d --rm --name nexus-engine-ci -p 127.0.0.1:11435:11435 \
  -e NEXUS_MOCK_OLLAMA=1 \
  -v "$PWD/secrets/nexus_p2p_token:/run/secrets/nexus_p2p_token:ro" \
  nexus-engine:local

# in another shell
curl --fail localhost:11435/health
curl --fail -H "Authorization: Bearer $(cat secrets/nexus_p2p_token)" localhost:11435/api/tags
docker exec nexus-engine-ci nexus-runtime --help
docker exec nexus-engine-ci nexus-ollama --help
docker exec nexus-engine-ci nexus-ir --help
docker exec nexus-engine-ci nexus-ternary --help
docker exec nexus-engine-ci python -c "import numpy, scipy, safetensors"
docker stop nexus-engine-ci
```

Or the full stack:

```bash
./scripts/gen-container-token.sh
docker compose up --build
# with Ollama:
NEXUS_MOCK_OLLAMA=0 docker compose --profile ollama up --build -d
docker compose exec ollama ollama pull llama3.2
```

---

## 6. Gate F — documentation and legal hygiene

- [ ] `README.md` quick start works verbatim on a clean machine *(verified via unit/E2E suites; 2026-12-07 cloud attempt in a fresh clone stopped inside `docker build` because the cloud's TLS proxy is not trusted in the build container, recorded as invalid in `HistoryTest/runs/2026-12-07_212006Z_release_bda41c2`; on the PC pass list)*
- [x] `docs/README.md` index links resolve *(verified by `T2-F20-04` and `coverage-audit.py --check` on 2026-11-22)*
- [x] `LICENSE-MIT` and `LICENSE-APACHE` present (dual license, matches `license = "MIT OR Apache-2.0"` in `Cargo.toml`)
- [x] `SECURITY.md` reporting path verified
- [x] `CONTRIBUTING.md` instructions match the actual toolchain versions (Rust >= 1.95, Node >= 22.13, Python >= 3.10; compared again on 2026-12-26)
- [ ] `docs/CHANGELOG.md` has the final `0.1.0` release tag entry *(currently tracks `[Unreleased]` and `[0.1.0-m4]` prior to tagging `v0.1.0`)*
- [x] no machine-specific Antigravity paths remain in tracked source/docs: `grep -RInE '/home/antigravity|jetski/scratch' --exclude-dir=.git --exclude-dir=.agents --exclude-dir=node_modules --exclude-dir=target --exclude-dir=e2e-reports --exclude-dir=scratch --exclude='fix-e2e-paths.py' --exclude='RELEASE_CHECKLIST.md' --exclude='RELEASE-VALIDATION.md' .` returns no results
- [x] no secrets or `.env` values committed *(verified by `T2-F20-03` on 2026-11-22)*
- [ ] `cargo audit` results recorded in `docs/SECURITY-LOG.md` *(2026-12-07: cargo-audit 0.22.0 over all four lockfiles, 0 vulnerabilities after the serde_json/cookie/pin-project-lite updates, `HistoryTest/runs/2026-12-07_211205Z_security-scan_d794d28` and SECURITY-LOG 2026-12-07; release-tag gate remains open until `cargo-audit` runs against the final `v0.1.0` tag; interim lockfile coverage is archived in `docs/SECURITY-LOG.md` via `osv-scanner` and `scripts/advisory-scan.py` scanning 795 packages with 0 new vulnerabilities and 0 secrets on 2026-11-27, plus `osv-scanner` 2.3.1 over `site/tools/package-lock.json` on 2026-12-01)*
- [x] `npm audit` and `npm audit --omit=dev` report zero findings (`found 0 vulnerabilities` verified on 2026-11-22); remediation and verification are in `docs/SECURITY-LOG.md`

---

## 7. Close-out

```bash
# 1. Record real results
cp e2e-reports/all.json docs/release/e2e-0.1.0.json

# 2. Update status documents
#    - PROJECT.md   : M5 -> DONE
#    - TEST_READY.md: actual pass counts + report path
#    - HANDOFF.md   : mark release-ready
#    - docs/CHANGELOG.md: final 0.1.0 entry
#    - RELEASE_CHECKLIST.md: tick every box

# 3. Tag
git tag -a v0.1.0 -m "NEXUS Engine v0.1.0"
git push origin v0.1.0
```

The tag push triggers `release.yml`, which builds and attaches platform
binaries to the GitHub release.

---

## 8. Known constraints to carry into M5

1. **Node 22.13+ is mandatory** (in the 23 line 23.4+). Node 20 (used by the previous CI draft) fails
   at `import { DatabaseSync } from 'node:sqlite'`. So do 22.5 to 22.12 and 23.0 to 23.3, which have the module only
   behind the flag `--experimental-sqlite`.
2. **Python deps are not vendored.** `numpy`, `scipy`, and `safetensors` must be
   installed; `setup-dev.sh` handles this in `.venv`.
3. **Track 2 includes native `.nexus` compilation/inference (`nexus-runtime`)** alongside kernel/IR tools; Tier 4 scenarios validate compilation and kernel equivalence cleanly, while real-hardware tok/s benchmarks remain under `N9/M9`.
4. **WGPU tests fall back to CPU SIMD** on runners without a GPU adapter; this is
   an intentional supported path, not a skip.
5. **AirLock threshold semantics** are `> 250` tokens (251 intercepts, 250 does
   not). Tier 2 asserts both sides of the boundary.
6. **Binary resolution** checks `target/release` before `target/debug`; the executable target is `nexus-ternary`.

---

## 9. Gate H — adversarial hardening (PROJECT.md M5 Phase 2)

The `234`-test suite (`234/234` passed on 2026-11-22) covers Tiers 1–4. Tier 5 adversarial and Gateway bridge hardening are verified separately via `python3 tests/security/run_tier5.py` and `node tests/security/run_gateway_proxy_integration.mjs`:

Required adversarial cases:

- [x] MCP allow-list defaults (fail-closed empty list), empty/duplicate/case-confusable entries, and authorization bypass attempts (`mcp-gateway` `96/96` + `run_gateway_proxy_integration.mjs`).
- [x] Caller-controlled `side_effect_level`, `approved`, `allow_write`, and `allow_destructive` fields cannot grant permissions or downgrade registered tool risk; authorization comes from trusted server-side policy (`tier5_adversarial_caller_risk_and_approval_fields_cannot_grant_execution` + live bridge).
- [x] stdio child-process environment leakage (platform essentials only; no cloud/API secrets or `NODE_OPTIONS`).
- [x] Filesystem sandbox traversal, absolute paths, symlink escapes (`nexus-desktop` & proxy tests), and path normalization.
- [x] Mock-mode environment parsing and invalid configuration fail-closed behavior (`T2-F20-05`, `nexus-desktop` env/CLI validation).
- [x] Proxy exposure checks: loopback defaults (`127.0.0.1`), Studio CSP/CSRF/SSRF guards (`CWE-918`).
- [x] Oversized JSON/tool outputs, bounded RE2 regex, SSE event limits, and rate-limiter key cardinality (`mcp-gateway` `96/96`).
- [x] SQLite injection/FTS edge cases, WAL recovery, session-scoped `ToolCache` isolation (`T2-F13-04`, `T4-04`), idempotency rejection, and provenance/approval bypass attempts (`33/33` `nexus-proxy` + `17/17` `nexus-store` + `14/14` `nexus-airlock` contracts & `verifier.rs` local `#/` `$ref`/composition/RE2 `pattern`).
- [x] GGUF/SafeTensors malformed offsets, integer overflow, truncation, and adversarial dimensions (`T2-F17-*`, `T2-F18-*`, `T2-F19-*`, `test_gguf_reader.py`).
- [ ] Full container-based runtime isolation + `cargo-audit` CVE report recorded prior to final tagged `v0.1.0` public release *(open until `v0.1.0` tagging; interim dependency coverage is logged in `docs/SECURITY-LOG.md` via `osv-scanner` and `scripts/advisory-scan.py` across 795 packages with 0 new vulnerabilities and 0 secrets)*.

Verified local execution: `cargo test --workspace` (`228` passed, `4` WGPU hardware ignored) + `src-tauri` (`2/2`) + `desktop/rust` (`12/12`) (these and the `nexus-desktop` and `desktop/electron` counts below were measured at the old paths; the folders are now under `deprecated/`), root `npm test` (`144` passed: `mcp-gateway` `96/96`, `nexus-cli` `9/9`, `nexus-desktop` `33/33` `v2.8.0` incl. Simple/Advanced modes, DnD layout customizer & Community Quorums Hub/Publishing, `baseline-runner` `6/6`), `desktop/electron` (`84/84`), Python (`test_gguf_reader.py` `12/12`, `test_compile_weights.py` `3/3`, `tests/test_*.py` `111` passed / `3` skipped), `234/234` E2E tests (`T1-4`), `python3 tests/security/run_tier5.py` (`mcp_gateway_http` `96/96` + `rust_proxy_policy` `1/1`), `node tests/security/run_gateway_proxy_integration.mjs` (`11/11`), `scripts/coverage-audit.py --check`, `scripts/verify-fourth-mode-checklist.py` (`16,860/16,860`), and `node scripts/generate-registry.mjs --check` (`20` toolkits, `8` quorums) passed on 2026-11-23 (`--features native-webview` Tauri GUI link requires WebKitGTK and `desktop/rust/frontend` Vite bundling requires `npm install`).

Write/destructive actions are default-denied unless the proxy operator explicitly
sets comma-separated exact tool names in `NEXUS_ALLOW_WRITE_TOOLS` or
`NEXUS_ALLOW_DESTRUCTIVE_TOOLS`. Request JSON risk/approval fields are legacy
wire-compatible fields only; they must not be treated as grants.

## 10. Definition of done for M5

1. `cargo test --workspace` passes.
2. `npm test` passes.
3. All 234 Tier 1–4 E2E tests pass, or every exception has an owner + issue link.
4. Tier 5 adversarial coverage is implemented and passes; exceptions have an owner + accepted-risk rationale.
5. CI is green on `main`, including all E2E tiers and the container smoke job.
6. Container build and mock-mode health/API smoke tests pass.
7. Live MCP integration is verified end-to-end; simulated adapters are clearly labeled and cannot substitute for real MCP execution.
8. Release checklist fully ticked.
9. `v0.1.0` tagged and released.
