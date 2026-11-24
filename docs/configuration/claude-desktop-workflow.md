# `.github/workflows/claude-desktop.yml` - installer builds of the redesigned NEXUS Desktop

**Location and format.** GitHub Actions workflow (YAML) at `.github/workflows/claude-desktop.yml`, added in plan PR 5
(section 10.1) on 2026-11-24. The older `release.yml` and `ci.yml` are unchanged. Changes take effect on the next run.

**What it does.** On a manual run or a pushed tag `desktop-v*`, two jobs build the installers of the Tauri app (the
universal app; the Electron variant was removed on 2026-11-24) with
[`claude-rust-package`](../commands/claude-rust-package.md), with the service programs bundled:

| Job | Runner | Builds | Checks |
|---|---|---|---|
| `linux` | `ubuntu-24.04` | Tauri deb + rpm | the installed deb in a real window (`tauri-smoke.mjs`) |
| `windows` | `windows-2025` | Tauri NSIS | none beyond the package script's own checks |
| `windows-signpath` (only when `SIGNPATH_ENABLED` is `true`; added 2026-11-24) | `windows-2025` | Tauri MSI, then signed by SignPath | [`external-signing.mjs verify`](../commands/external-signing.md): signatures, publisher, contents, versions |

Each job keeps its output folders (installers, SBOMs, `package-manifest.json`, `SHA256SUMS`) as a workflow artifact
for 14 days (the unsigned MSI sent to SignPath for 1 day). Nothing is published and no release is created.

## Settings and their security effect

| Setting | Value | Security effect |
|---|---|---|
| `on` | `workflow_dispatch`, `push.tags: desktop-v*` | No run on pull requests, so forked code never runs with this workflow's token. |
| `permissions` | `contents: read`; the `windows-signpath` job adds `actions: read` | Least privilege for `GITHUB_TOKEN` (NIST AC-6). `actions: read` lets SignPath read the run and download the artifact with the job's token. |
| `concurrency` | per ref, cancel in progress | One build per ref. |
| action pins | full commit SHAs: `actions/checkout` v7.0.1 `3d3c42e5…`, `actions/setup-node` v7.1.0 `949feb24…`, `actions/upload-artifact` v7.0.2 `cf430e03…` (read with `git ls-remote` on 2026-11-24); `signpath/github-action-submit-signing-request` v3.2 `a2c5b60d9c75f073142b653c354b632eedce097b` (read with `git ls-remote` on 2026-11-24, released 2026-11-20) | A moved tag cannot change what runs (SLSA, CWE-829). The only third-party action is SignPath's, in the optional signing job; Rust comes from rustup and `rust-toolchain.toml`. |
| `persist-credentials` | `false` | Later steps cannot push with the checkout token. |
| installs | `npm ci --ignore-scripts` from lock files; `cargo --locked` | Only locked, hash-checked code is installed (CWE-494). |
| `NODE_VERSION` | `22` | Node.js 22.13+ is needed by the gateway (`node:sqlite`). |
| `timeout-minutes` | 90 (`windows-signpath`: 225: about 90 to build, up to 120 waiting for approval in SignPath, the rest to check) | A hung build does not hold a runner. |
| `retention-days` | 14 | Unsigned test installers do not linger. |

Secrets: none in `linux` and `windows`; their `package-manifest.json` says `"signed": false`, and those installers
must not be offered as trusted releases.

### `windows-signpath` settings (off until the owner sets SignPath up)

| Setting | Type | Default | Required | Security effect |
|---|---|---|---|---|
| `if: vars.SIGNPATH_ENABLED == 'true'` | repository variable | unset (job skipped) | yes, to run | The job is off unless the owner turns it on. |
| `environment: signpath` | GitHub environment | must be created by the owner | yes | Give it required reviewers (the owner) and deployment branches/tags `main` and `desktop-v*`; its secret is released only after approval (NIST AC-6, IA-5). On GitHub Free, required reviewers work only in public repositories, which SignPath Foundation needs anyway. |
| `secrets.SIGNPATH_API_TOKEN` | environment secret | none | yes | Token of a SignPath CI user with only the submitter role. Never put it in a repository variable or a script. |
| `vars.SIGNPATH_ORGANIZATION_ID`, `SIGNPATH_PROJECT_SLUG`, `SIGNPATH_ARTIFACT_CONFIGURATION_SLUG` | repository variables | none | yes | Which SignPath organization, project and artifact configuration. Not secret. |
| `vars.SIGNPATH_RELEASE_POLICY_SLUG` | repository variable | none | yes | Used on `desktop-v*` tags; in SignPath give it manual approval and allowed branches `main` and `desktop-v*`. |
| `vars.SIGNPATH_TEST_POLICY_SLUG` | repository variable | none | yes | Used on manual runs; the result is marked `TEST-SIGNED-not-for-release`. |
| `vars.SIGNPATH_PUBLISHER` | repository variable | none | yes for tag runs | Expected signer common name, for example `SignPath Foundation`; the check fails on any other. |
| `vars.SIGNPATH_CERT_THUMBPRINT` | repository variable, 40 hex | none | no | Pins the certificate; update when SignPath renews it. |
| `wait-for-completion-timeout-in-seconds` | number | 7200 | | Time for the approver in SignPath. |
| `NEXUS_PRODUCT_VERSION` | job environment | from `external-signing.mjs version` | | Same version in every signed program (SignPath's metadata rule). |

TODO(security): macOS notarisation and update signing (minisign) in CI are added only once the owner supplies those
certificates and keys, as secrets of a protected environment with required reviewers. Full setup:
[`features/signpath-signing.md`](../features/signpath-signing.md).

## How to run

GitHub > Actions > "claude-desktop installers" > Run workflow, or push a tag such as `desktop-v0.1.0`. Download the
artifact and check it with `sha256sum -c SHA256SUMS` inside each output folder.

## Changing it safely

Pin any new action to a full SHA with its tag in a comment, keep `permissions` read-only unless a step really needs
more (and then only in that job), and never add `pull_request_target`. Changes should be reviewed by the owner.
