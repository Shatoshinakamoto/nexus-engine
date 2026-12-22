# CI/CD Workflows

| Workflow | Trigger | Purpose |
|---|---|---|
| `ci.yml` | push to `main`, PR to `main`, manual (a branch without a PR gets no automatic run) | Rust build + unit tests, TypeScript build + tests, E2E suite validation, 4-tier E2E matrix |
| `release.yml` | tag `v*`, manual | Builds Linux/macOS/Windows binaries and publishes a GitHub release |
| `rust-pin-age.yml` | every Friday, manual, PR to `main` that changes the pin, a container file or the check | Read-only: turns red when the pinned Rust release is more than 14 days behind the newest stable one, or when a container file builds with another release; see `docs/configuration/rust-pin-age-workflow.md` |
| `site-live.yml` | push to `main` that changed `site/`, manual | Moves the branch `site-live` forward so Vercel publishes the site; see `docs/configuration/site-live-workflow.md` |

## Required repositories settings

- **Actions** must be enabled for the repository.
- For branch protection on `main`, require the `rust`, `js`, `e2e-validate`,
  and `E2E tier 1..4` checks before merging.
- `release.yml` needs `contents: write` (already declared) and the default
  `GITHUB_TOKEN`; no extra secrets are required.

## Artifacts

| Artifact | Contents | Retention |
|---|---|---|
| `nexus-binaries` | `nexus-proxy`, `nexus-ir`, `nexus-ternary` | 7 days |
| `e2e-tier-N-report` | `tierN.json`, `tierN.log` | 14 days |
| `release-<target>` | packaged binaries for one platform | 90 days |

## Rust version

No workflow names a Rust version. The release for every job comes from `rust-toolchain.toml` in the repository
root (one exact release; see `docs/configuration/rust-toolchain.md` for how and how often to raise it, and
`rust-pin-age.yml` for the weekly check that it is not out of date). rustup
reads that file for each `cargo` call inside the checkout and downloads the release first when it is missing, so
CI and a local run use the same compiler, clippy and rustfmt. The `fuzz` job is the one exception: its fuzz steps
set `RUSTUP_TOOLCHAIN: nightly`.

## Local equivalents

```bash
make test           # cargo test + npm test
make validate       # E2E suite contract validation
make e2e-report     # all four tiers with JSON report
bash scripts/setup-dev.sh
python3 -I scripts/rust_toolchain.py check       # rustc in this checkout is the pinned release
python3 -I scripts/rust_toolchain.py freshness   # the pin is not behind the newest stable release
```
