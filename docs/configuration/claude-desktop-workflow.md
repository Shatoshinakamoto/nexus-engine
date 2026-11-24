# `.github/workflows/claude-desktop.yml` - unsigned installer builds of the redesigned NEXUS Desktop

**Location and format.** GitHub Actions workflow (YAML) at `.github/workflows/claude-desktop.yml`, added in plan PR 5
(section 10.1) on 2026-11-24. The older `release.yml` and `ci.yml` are unchanged. Changes take effect on the next run.

**What it does.** On a manual run or a pushed tag `desktop-v*`, two jobs build the installers of both variants with
the package scripts ([`claude-rust-package`](../commands/claude-rust-package.md),
[`claude-electron-package`](../commands/claude-electron-package.md)), with the service programs bundled:

| Job | Runner | Builds | Checks |
|---|---|---|---|
| `linux` | `ubuntu-24.04` | Tauri deb + rpm, Electron deb + rpm | `package-check.mjs` on the packaged Electron app; the installed Tauri deb in a real window (`tauri-smoke.mjs`) |
| `windows` | `windows-2025` | Tauri NSIS, Electron NSIS | the fuse read-back inside the Electron package script |

Each job keeps its output folders (installers, SBOMs, `package-manifest.json`, `SHA256SUMS`) as a workflow artifact
for 14 days. Nothing is published and no release is created.

## Settings and their security effect

| Setting | Value | Security effect |
|---|---|---|
| `on` | `workflow_dispatch`, `push.tags: desktop-v*` | No run on pull requests, so forked code never runs with this workflow's token. |
| `permissions` | `contents: read` | Least privilege for `GITHUB_TOKEN` (NIST AC-6). |
| `concurrency` | per ref, cancel in progress | One build per ref. |
| action pins | full commit SHAs: `actions/checkout` v7.0.1 `3d3c42e5…`, `actions/setup-node` v7.1.0 `949feb24…`, `actions/upload-artifact` v7.0.2 `cf430e03…` (read with `git ls-remote` on 2026-11-24) | A moved tag cannot change what runs (SLSA, CWE-829). No third-party actions; Rust comes from rustup and `rust-toolchain.toml`. |
| `persist-credentials` | `false` | Later steps cannot push with the checkout token. |
| installs | `npm ci` from lock files; `--ignore-scripts` except `claude-electron` (Electron's binary download, checked by its SHA-256 list); `cargo --locked` | Only locked, hash-checked code is installed (CWE-494). |
| `NODE_VERSION` | `22` | Node.js 22.13+ is needed by the gateway (`node:sqlite`). |
| `timeout-minutes` | 90 | A hung build does not hold a runner. |
| `retention-days` | 14 | Unsigned test installers do not linger. |

Secrets: none. **Signing is not set up.** TODO(security): Windows Authenticode, macOS notarisation and update signing
(plan section 10.4) are added only once the owner supplies certificates and keys, as secrets of a protected
environment with required reviewers. Until then `package-manifest.json` says `"signed": false`, and the installers
must not be offered as releases.

## How to run

GitHub > Actions > "claude-desktop installers" > Run workflow, or push a tag such as `desktop-v0.1.0`. Download the
artifact and check it with `sha256sum -c SHA256SUMS` inside each output folder.

## Changing it safely

Pin any new action to a full SHA with its tag in a comment, keep `permissions` read-only unless a step really needs
more (and then only in that job), and never add `pull_request_target`. Changes should be reviewed by the owner.
