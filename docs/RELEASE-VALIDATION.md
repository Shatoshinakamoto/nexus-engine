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
| Rust | 1.75 (stable) | `cargo`, `rustfmt`, `clippy` |
| Node.js | **22.5** | native `node:sqlite` is used by the gateway and CLI |
| Python | 3.10 | E2E runner + Track 2 compiler |
| Disk | ~4 GB | Rust debug/release target dir plus fixtures |

Bootstrap everything:

```bash
git clone https://github.com/Shatoshinakamoto/nexus-engine.git
cd nexus-engine
bash scripts/setup-dev.sh
```

`setup-dev.sh` verifies versions, installs npm workspaces, builds TypeScript,
creates `.venv` with `numpy`/`scipy`/`safetensors`, and runs suite validation.

### The one command (recommended)

Once bootstrapped, the whole runbook below executes as:

```bash
bash scripts/release-check.sh                 # all gates
bash scripts/release-check.sh --with-docker   # + container smoke test
bash scripts/release-check.sh --skip-build    # re-run tiers only
```

It writes `e2e-reports/summary.md` (gate table, tier totals, commit/toolchain
versions) and `e2e-reports/tierN.json`, and exits non-zero if anything fails.
The individual gates are documented next for when you need to drill in.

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
AST checks or lower the tier thresholds.

---

## 2. Gate B — compile and unit-test

```bash
cargo build --release --workspace
cargo test --workspace
npm run build && npm test
```

Expected:

- six workspace crates compile without warnings,
- `cargo test --workspace` green (library unit tests, including ternary
  quantization and IR parsing properties),
- `npm test` green for `mcp-gateway`, `nexus-cli`, `baseline-runner`.

Artifacts required by the E2E harness:

```text
target/release/nexus-proxy
target/release/nexus-ir
target/release/nexus-ternary        # or nexus-ternary-kernels (fallback)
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

- `rust` — fmt/clippy (informational), release build, unit tests, binary artifact
- `js` — Node 22 install, build, tests, CLI smoke test
- `e2e-validate` — Python compile + suite validation
- `e2e` — matrix over tiers 1–4, each uploading `tierN.json` + `tierN.log`

Open a PR from the working branch to `main` and require all five checks. Once
green, the same workflow guards every future change.

Release packaging: `.github/workflows/release.yml` builds Linux/macOS/Windows
binaries on tag `v*` and publishes a GitHub release with generated notes.

---

## 5. Gate E — container smoke test

```bash
docker build -t nexus-engine:local .
docker run --rm -p 127.0.0.1:11435:11435 \
  -e NEXUS_MOCK_OLLAMA=1 nexus-engine:local

# in another shell
curl -s localhost:11435/health
curl -s localhost:11435/api/tags
```

Or the full stack:

```bash
docker compose up --build                      # mock upstream
# with a real local model:
NEXUS_MOCK_OLLAMA=0 docker compose --profile ollama up --build
docker compose exec ollama ollama pull llama3.2
```

---

## 6. Gate F — documentation and legal hygiene

- [ ] `README.md` quick start works verbatim on a clean machine
- [ ] `docs/README.md` index links resolve
- [ ] `LICENSE-MIT` and `LICENSE-APACHE` present (dual license, matches `Cargo.toml`)
- [ ] `SECURITY.md` reporting path verified
- [ ] `CONTRIBUTING.md` instructions match the actual toolchain versions
- [ ] `docs/CHANGELOG.md` has the `0.1.0` entry
- [ ] no `antigravity`-specific paths remain: `grep -rn antigravity .`
- [ ] no secrets or `.env` values committed
- [ ] `cargo audit` and `npm audit --omit=dev` results in `docs/SECURITY-LOG.md`

---

## 7. Gate G — Desktop Command Center

No Electron download is required for this gate; it exercises the pure-Node logic
the app is built on.

```bash
node --test desktop/electron/test/*.test.js          # proxy client, supervisor, IPC guard
python3 scripts/coverage-audit.py --check   # F-21 documented + tested
```

- [ ] All desktop tests pass (`node --test desktop/electron/test/*.test.js`)
- [ ] `scripts/coverage-audit.py --check` exits 0 with F-01…F-21 covered
- [ ] `docs/COVERAGE.md` is regenerated and committed when scope changes
- [ ] Manual smoke (optional, needs a display): `npm --prefix desktop/electron install && npm --prefix desktop/electron start`
      → state goes `starting → running`, `/health` panel returns `{"status":"ok"}`,
      Start/Stop buttons follow the supervisor state, proxy logs stream.

---

## 8. Close-out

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

## 9. Known constraints to carry into M5

1. **Node 22.5+ is mandatory.** Node 20 (used by the previous CI draft) fails
   at `import { DatabaseSync } from 'node:sqlite'`.
2. **Python deps are not vendored.** `numpy`, `scipy`, and `safetensors` must be
   installed; `setup-dev.sh` handles this in `.venv`.
3. **Track 2 is a compiler/kernels library, not an inference server.** Tier 4
   scenarios validate the compilation pipeline and kernels, not text generation.
4. **WGPU tests fall back to CPU SIMD** on runners without a GPU adapter; this is
   an intentional supported path, not a skip.
5. **AirLock threshold semantics** are `> 250` tokens (251 intercepts, 250 does
   not). Tier 2 asserts both sides of the boundary.
6. **Binary resolution** checks `target/release` before `target/debug`, and
   accepts `nexus-ternary-kernels` as an alias for `nexus-ternary`.

---

## 10. Definition of done for M5

1. `cargo test --workspace` passes.
2. `npm test` passes.
3. All 234 E2E tests pass, or every exception has an owner + issue link.
4. CI is green on `main`.
5. Container smoke test passes.
6. Release checklist fully ticked.
7. `v0.1.0` tagged and released.
