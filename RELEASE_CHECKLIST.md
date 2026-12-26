# NEXUS Engine — Public Release Checklist (v0.1.0)

Goal: ship a fully functional repository where every remaining step is
**execution**, not construction. The complete procedure is in
[`docs/RELEASE-VALIDATION.md`](docs/RELEASE-VALIDATION.md).

---

## Pre-flight (scaffolding — complete)

- [x] Root README with container + native quick starts and real endpoints
- [x] End-user guides (`docs/user-guide/`)
- [x] Track 2 documentation (`docs/track2/`)
- [x] `scripts/run-proxy.sh` + `scripts/setup-dev.sh` + expanded `Makefile`
- [x] Portable E2E harness (`NEXUS_E2E_SCRATCH`, dynamic `REPO_ROOT`)
- [x] `tests/e2e/README.md`
- [x] Real CI: Rust build/tests, TS build/tests, suite validation, 4-tier E2E matrix
- [x] Tagged release workflow with multi-OS binaries
- [x] `Dockerfile` + `docker-compose.yml` + `.dockerignore`
- [x] `LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE` (matches `Cargo.toml` dual license)
- [x] `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue/PR templates
- [x] `rust-toolchain.toml`, pinned npm lockfile, pinned Python requirements
- [x] `docs/RELEASE-VALIDATION.md` runbook
- [x] `HANDOFF.md` current

---

## Gate 0 — Bootstrap

```bash
bash scripts/setup-dev.sh
```

- [x] Node reports ≥ 22.13, in the 23 line ≥ 23.4 (sandbox: v24.22.2)
- [x] `npm run build` produces all workspace `dist/` trees
- [x] `.venv` contains numpy, scipy, safetensors (or system Python 3.11)

Gates 1–3, 6, 8, and 9 below reflect local workspace execution; CI, Docker container builds, `cargo audit`, native GUI installer packaging (NEXUS Desktop installers from `claude-rust/`), and `v0.1.0` tagging run against the pushed commit/runner environment.

---

## Gate 1 — Static contract validation

```bash
python3 tests/e2e/run_e2e.py --validate-suite
```

- [x] 234 tests registered (100 / 100 / 22 / 12)
- [x] F-01…F-20 coverage thresholds pass
- [x] AST non-triviality passes (local structural validator passed)

---

## Gate 2 — Build and unit tests

```bash
cargo build --release --workspace
cargo test --workspace
npm test
```

- [x] All workspace crates compile in release mode (`nexus-store`, `nexus-airlock`, `nexus-packer`, `nexus-proxy`, `nexus-ir`, `nexus-ternary-kernels`, `nexus-ollama`, `nexus-runtime`)
- [x] `nexus-proxy`, `nexus-runtime`, `nexus-ollama`, `nexus-ir`, `nexus-ternary` exist in `target/release/`
- [x] Rust unit tests green (`228` passed, `4` WGPU hardware ignored + `12/12` `desktop/rust` + `2/2` `src-tauri`)
- [x] TypeScript tests green (`144` root workspace tests + `83` `desktop/electron` tests)
  - Note (2026-11-24): the two items above were measured at the old paths. `desktop/rust` is now `deprecated/desktop-rust`, `src-tauri` is now `deprecated/nexus-desktop/src-tauri`, and `desktop/electron` is now `deprecated/desktop-electron`. See [`deprecated/README.md`](deprecated/README.md).
- [x] NEXUS Desktop tests green (the default desktop app, `claude-ui/` and `claude-rust/`; measured 2026-11-24 in the cloud): `claude-ui` `131/131` tests and a clean typecheck, `claude-rust` script tests `27/27`, `claude-rust-core` Cargo tests `155` + `12` pass (`npm run desktop:test`, `scripts/release-check.sh` gate A3)
- [x] Deprecated desktop apps still green after the move (measured 2026-11-24 in the cloud): Electron `84/84` (`npm run desktop:deprecated:test`, gate A3b), `deprecated/desktop-rust` `12/12`, `deprecated/nexus-desktop/src-tauri` `2/2`, and `deprecated/nexus-desktop` `34` tests in root `npm test`. They are not shipped in a release.
- [x] CLI smoke: `node packages/nexus-cli/dist/index.js --help` (incl. `tools catalog`, `tools add`, `registry generate`, also baseline-runner `--help`) & `node scripts/generate-registry.mjs --check` (`20` toolkits, `8` quorums)

---

## Gate 3 — E2E tiers

```bash
mkdir -p e2e-reports
python3 tests/e2e/run_e2e.py --all --json-report e2e-reports/all.json
```

- [x] Tier 1 — 100 passed
- [x] Tier 2 — 100 passed
- [x] Tier 3 — 22 passed
- [x] Tier 4 — 12 passed
- [x] Report validated locally (`e2e-reports/all.json` generated and verified cleanly; ignored/ephemeral artifact)

---

## Gate 4 — CI green

- [ ] `rust` job green on pushed release commit
- [ ] `js` job green
- [ ] `e2e-validate` job green
- [ ] `E2E tier 1..4` jobs green
- [ ] `container-smoke` image build and mock endpoint checks green
- [ ] Branch protection on `main` requires all checks

*2026-12-07 review:* GitHub Actions has not started a run since 2026-11-19 (every run since then sits in `queued`),
so none of the CI boxes above can turn green through Actions. Owner, 2026-12-07: ignore Actions; as an optional
alternative the same workflow jobs run locally on the PC (check 12 in `docs/qa/pc-pass-desktop-p2p-release.md`). The same jobs pass when run directly in the cloud
(`HistoryTest/runs/2026-12-07_211211Z_runtime_d794d28`, `2026-12-07_211759Z_claude-ui_bed7bea`). Branch protection
that requires checks would also block the owner's 2026-12-05 rule to commit directly to `main`; it stays open as the
owner's call at release time.

---

## Gate 5 — Container

```bash
docker build --build-context nexus-database=../nexus-database -t nexus-engine:local .   # nexus-database lies beside this folder
scripts/gen-container-token.sh   # the container refuses to start without a bearer token (p2p-ai profile)
docker run --rm -p 127.0.0.1:11435:11435 -e NEXUS_MOCK_OLLAMA=1 \
  -v "$PWD/secrets/nexus_p2p_token:/run/secrets/nexus_p2p_token:ro" nexus-engine:local
curl -s localhost:11435/health
```

- [x] Image builds (verify in CI `container-smoke` or Docker-enabled host) (2026-11-24, local Docker host)
- [x] Healthcheck reports healthy (2026-11-24, local Docker host)
- [x] `nexus-runtime --help`, `nexus-ollama --help`, `nexus-ir --help` and `nexus-ternary --help` work inside the image (2026-11-24, local Docker host)
- [x] Python imports `numpy`, `scipy`, and `safetensors` inside the image (2026-11-24, local Docker host)
- [x] `docker compose up --build` works (2026-11-24, local Docker host)

---

## Gate 6 — Security and legal

- [x] `cargo audit` output recorded in `docs/SECURITY-LOG.md` (2026-11-24)
- [x] `npm audit` and `npm audit --omit=dev` report zero vulnerabilities (2026-11-19; remediation recorded in `docs/SECURITY-LOG.md`)
- [x] No `.env` files found; credential-pattern matches are deliberate synthetic redaction-test fixtures (reviewed locally)
- [x] `grep -RInE '/home/antigravity|jetski/scratch' --exclude='fix-e2e-paths.py' --exclude='RELEASE_CHECKLIST.md' --exclude='RELEASE-VALIDATION.md' .` returns no results (re-verified locally)
- [x] License files present and referenced by README and `Cargo.toml`

---

## Gate 7 — Status documents

- [x] `PROJECT.md` — M5–M7 marked **DONE**, M8 status synced
- [x] `TEST_READY.md` — real pass counts + Tier 1–5 summary recorded
- [ ] `docs/CHANGELOG.md` — promote `[Unreleased]` to `[0.1.0]` on release tag commit
- [x] `HANDOFF.md` — updated with current local test & Desktop status
- [ ] This checklist 100% ticked after CI, Docker, and `cargo audit` pass on tag commit

---

## Gate 8 — Live MCP integration

- [x] Live Rust-proxy↔Gateway integration harness (`tests/security/run_gateway_proxy_integration.mjs`), disposable stdio fixture, and CI job/release-gate wiring executed (`11/11` passed locally; Windows runner remains for Windows host).
- [x] MCP Gateway has a supported runtime/host lifecycle for configured servers (`packages/mcp-gateway/src/host/service.ts`).
- [x] Rust proxy tool execution is connected to the Gateway and verified with real stdio/SSE MCP fixtures (`run_gateway_proxy_integration.mjs` + `mcp-gateway` `96/96`).
- [x] Calls are authenticated across the process boundary; server/tool allow-lists are deny-by-default.
- [x] Side-effect classifications and write/destructive approvals are derived from trusted server-side policy, never granted by caller-controlled request fields.
- [x] End-to-end tests prove stdio/SSE tool discovery, call, result redaction, timeout, disconnect, and failure handling.
- [x] Mock/simulated tool paths are clearly distinguished from real execution and cannot report simulated writes/deletes as real mutations.

## Gate 9 — Tier 5 adversarial hardening

- [x] Dedicated Tier 5 runner at `tests/security/run_tier5.py` passes (`mcp_gateway_http` `96/96` + `rust_proxy_policy` `1/1`).
- [x] Gate H adversarial cases covered across MCP, process env, filesystem, resources, SQLite/cache/provenance, and binary parsers (`docs/RELEASE-VALIDATION.md § 9`).
- [x] Findings fixed or tracked (`docs/SECURITY-LOG.md` & `docs/RELEASE-VALIDATION.md`).
- [x] Tier 5 metrics linked in `TEST_READY.md` and `docs/RELEASE-VALIDATION.md`.

## Gate 10 — Tag and publish

```bash
git tag -a v0.1.0 -m "NEXUS Engine v0.1.0"
git push origin v0.1.0
```

- [ ] `release.yml` published the GitHub release
- [ ] Linux, macOS, and Windows assets attached
- [ ] Release notes mention the dual license and security reporting path

---

## Success criteria

1. `bash scripts/setup-dev.sh` succeeds on a clean machine.
2. `make release && make test` succeed.
3. `python3 tests/e2e/run_e2e.py --validate-suite` passes.
4. All four E2E tiers pass (or every exception has an owner + issue).
5. A new user reaches a working mock proxy in under 10 minutes via README.
6. CI is green on `main`.
7. `v0.1.0` tag produces downloadable binaries.
