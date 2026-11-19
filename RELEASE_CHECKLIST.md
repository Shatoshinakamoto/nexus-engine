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

- [ ] Node reports ≥ 22.5
- [ ] `npm run build` produces all three `dist/` trees
- [ ] `.venv` contains numpy, scipy, safetensors

---

## Gate 1 — Static contract validation

```bash
python3 tests/e2e/run_e2e.py --validate-suite
```

- [ ] 234 tests registered (100 / 100 / 22 / 12)
- [ ] F-01…F-20 coverage thresholds pass
- [ ] AST non-triviality passes

---

## Gate 2 — Build and unit tests

```bash
cargo build --release --workspace
cargo test --workspace
npm test
```

- [ ] All six crates compile in release mode
- [ ] `nexus-proxy`, `nexus-ir`, `nexus-ternary` exist in `target/release/`
- [ ] Rust unit tests green
- [ ] TypeScript tests green
- [ ] CLI smoke: `node packages/nexus-cli/dist/index.js --help`

---

## Gate 3 — E2E tiers

```bash
mkdir -p e2e-reports
python3 tests/e2e/run_e2e.py --all --json-report e2e-reports/all.json
```

- [ ] Tier 1 — 100 passed
- [ ] Tier 2 — 100 passed
- [ ] Tier 3 — 22 passed
- [ ] Tier 4 — 12 passed
- [ ] Report archived (`e2e-reports/all.json` or `docs/release/e2e-0.1.0.json`)

---

## Gate 4 — CI green

- [ ] `rust` job green
- [ ] `js` job green
- [ ] `e2e-validate` job green
- [ ] `E2E tier 1..4` jobs green
- [ ] `container-smoke` image build and mock endpoint checks green
- [ ] Branch protection on `main` requires all checks

---

## Gate 5 — Container

```bash
docker build -t nexus-engine:local .
docker run --rm -p 127.0.0.1:11435:11435 -e NEXUS_MOCK_OLLAMA=1 nexus-engine:local
curl -s localhost:11435/health
```

- [ ] Image builds
- [ ] Healthcheck reports healthy
- [ ] `nexus-ir --help` and `nexus-ternary --help` work inside the image
- [ ] Python imports `numpy`, `scipy`, and `safetensors` inside the image
- [ ] `docker compose up --build` works

---

## Gate 6 — Security and legal

- [ ] `cargo audit` output recorded in `docs/SECURITY-LOG.md`
- [ ] `npm audit --omit=dev` output recorded
- [ ] No secrets or `.env` files committed
- [ ] `grep -RInE '/home/antigravity|jetski/scratch' --exclude='fix-e2e-paths.py' .` returns no results
- [ ] License files present and referenced by README and `Cargo.toml`

---

## Gate 7 — Status documents

- [ ] `PROJECT.md` — M5 marked **DONE**
- [ ] `TEST_READY.md` — real pass counts + report path
- [ ] `docs/CHANGELOG.md` — `0.1.0` entry with date
- [ ] `HANDOFF.md` — release-ready
- [ ] This checklist fully ticked

---

## Gate 8 — Live MCP integration

- [ ] MCP Gateway has a supported runtime/host lifecycle for configured servers.
- [ ] Rust proxy tool execution is connected to the Gateway or the product scope explicitly excludes live MCP execution.
- [ ] Calls are authenticated across the process boundary; server/tool allow-lists are deny-by-default.
- [ ] Side-effect classifications and write/destructive approvals are derived from trusted server-side policy, never granted by caller-controlled request fields.
- [ ] End-to-end tests prove real stdio/SSE tool discovery, call, result redaction, timeout, disconnect, and failure handling.
- [ ] Mock/simulated tool paths are clearly distinguished from real execution and cannot report simulated writes/deletes as real mutations.

## Gate 9 — Tier 5 adversarial hardening

- [ ] Dedicated Tier 5 adversarial suite/runner implemented as required by PROJECT.md M5 Phase 2.
- [ ] MCP allow-list, child-process env, filesystem sandbox, proxy exposure, resource limits, SQLite, cache/provenance, and binary parser attacks covered.
- [ ] Findings fixed or tracked with an explicit owner and accepted-risk rationale.
- [ ] Tier 5 reports archived and linked from TEST_READY.md / HANDOFF.md.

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
