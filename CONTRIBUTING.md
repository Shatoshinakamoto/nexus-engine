# Contributing to NEXUS Engine

Thanks for taking a look. This project has an unusually strict contract: the
E2E suite is treated as the source of truth for behaviour, and security
annotations are mandatory in source files. The notes below keep contributions
merge-able.

---

## 1. Ground rules

1. **Do not weaken tests.** Fix the implementation, not the assertion. The suite
   validator rejects stubbed bodies and enforces coverage thresholds.
2. **Do not commit secrets, databases, or build output.** `.gitignore` covers
   the common cases; check `git status` before pushing.
3. **Keep the security headers.** Every Rust/Python/TypeScript source file and
   each `tests/e2e/*.py` file starts with the `@file`, `@description`,
   `@security`, `@compliance`, `@cwe` style header block required by
   [`CLAUDE.md`](./CLAUDE.md).
4. **One logical change per PR.** Include tests and documentation updates.

## 2. Toolchain

| Tool | Version |
|---|---|
| Rust | through [rustup](https://rustup.rs), which installs the release pinned in `rust-toolchain.toml`; the workspace needs 1.95 or newer |
| Node.js | ≥ 22.13, in the 23 line ≥ 23.4 (from these versions on `node:sqlite` works without a flag) |
| Python | ≥ 3.10 |

```bash
bash scripts/setup-dev.sh
```

## 3. Development loop

```bash
# Rust (no `--all`: it would also rewrite the files of the neighbouring nexus-database checkout)
cargo fmt
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# TypeScript
npm run build
npm test

# E2E contract
python3 tests/e2e/run_e2e.py --validate-suite

# Targeted E2E run
python3 tests/e2e/run_e2e.py --feature F-05 --tier 1
```

`make` wraps most of these (`make test`, `make validate`, `make e2e-report`).

## 4. Repository layout

| Path | Contents |
|---|---|
| `crates/nexus-store` | SQLite state engine, FTS5 + vector search, tool router |
| `crates/nexus-airlock` | Tool-output interception, artifact storage, `artifact.query` |
| `crates/nexus-packer` | Token budgeting, KV-prefix stabiliser, virtual tools |
| `crates/nexus-proxy` | Axum HTTP/SSE proxy, cache, failure memory, verifier, workflows |
| `crates/nexus-ir` | Track 2 zero-copy model IR inspector + router |
| `crates/nexus-ternary-kernels` | Track 2 ternary quantization + kernels |
| `packages/mcp-gateway` | MCP host pool, ToolCard compiler, security middleware |
| `packages/nexus-cli` | Developer CLI |
| `benchmarks/baseline-runner` | Comparative benchmark (20 MCP tools) |
| `research/weight-compiler` | Python SVD + ternary weight compiler |
| `tests/e2e` | 234-test opaque-box suite |
| `docs/` | Living documentation + compliance artefacts |

## 5. Coding standards

- **Rust**: edition 2021, `thiserror` for errors, no `unwrap()` on untrusted
  input, saturating/checked arithmetic for sizes derived from files or headers.
- **TypeScript**: `strict` + `noUncheckedIndexedAccess`; no `any` in public
  APIs; validate external JSON with Zod.
- **Python**: type hints on public functions; all subprocess calls must have
  timeouts; all SQL must be parameterized.
- **SQL**: never interpolate user input. Use `?` placeholders.
- **Paths**: never hard-code absolute paths; derive from `Path(__file__)` or
  environment variables.
- **Logs**: never log raw payloads, tokens, or API keys.

## 6. Commit messages

Conventional commits, imperative mood:

```text
feat(airlock): add artifact.query offset paging
fix(proxy): reject oversized SSE frames
docs(track2): document calibration metrics
test(e2e): tighten T2-14 boundary assertion
ci: run E2E tiers in a matrix
```

## 7. Pull requests

Use the PR template. A PR is ready when:

- [ ] `cargo test --workspace` passes
- [ ] `npm test` passes
- [ ] `python3 tests/e2e/run_e2e.py --validate-suite` passes
- [ ] affected E2E tiers pass
- [ ] docs updated (feature + command + changelog when behaviour changes)
- [ ] no secrets, no generated artifacts, no `antigravity` paths
- [ ] CI is green

## 8. Security issues

Do **not** open a public issue. Follow [`SECURITY.md`](./SECURITY.md).
