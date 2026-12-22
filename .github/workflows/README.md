# CI/CD Workflows

| Workflow | Trigger | Purpose |
|---|---|---|
| `ci.yml` | push to `main`, PR to `main`, manual (a branch without a PR gets no automatic run) | Rust build + unit tests, TypeScript build + tests, E2E suite validation, 4-tier E2E matrix |
| `release.yml` | tag `v*`, manual | Builds Linux/macOS/Windows binaries and publishes a GitHub release |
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

## Local equivalents

```bash
make test           # cargo test + npm test
make validate       # E2E suite contract validation
make e2e-report     # all four tiers with JSON report
bash scripts/setup-dev.sh
```
