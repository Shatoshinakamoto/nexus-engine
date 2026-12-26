# `.github/workflows/ci.yml` - continuous integration for the engine, NEXUS Desktop and the deprecated desktop apps

**Location and format.** GitHub Actions workflow (YAML) at `.github/workflows/ci.yml`, shown in GitHub as "CI".
GitHub reads the file from the commit that triggered the run, so a change takes effect on the next push or pull
request that contains it. There is nothing to reload. The installers of NEXUS Desktop are built by a separate
workflow, [`claude-desktop.yml`](claude-desktop-workflow.md); this page covers only `ci.yml`.

**What it does.** On every push to `main` and every pull request into `main`, it builds and tests the Rust workspace, the TypeScript workspaces,
the Python suites and the container image, runs the four end-to-end tiers, and tests NEXUS Desktop and the
deprecated desktop apps. A last job, `release-gate`, sums up the required jobs in one check for branch protection.

**Change of 2026-11-24.** The old desktop apps moved to `deprecated/` at the owner's request, and NEXUS Desktop
(`claude-ui/` and `claude-rust/`) became the default desktop app ([`deprecated/README.md`](../../deprecated/README.md)).
On that day the new `desktop` job was added, and the deprecated test steps in the `rust`, `js` and `windows-build`
jobs were pointed at the new paths.

**Change of 2026-12-22.** A run on `main` that has started is no longer cancelled by the next push
(`concurrency.cancel-in-progress` is now an expression, see Workflow settings). Before, every push to `main`
cancelled the run before it. Pushes arrived about every 6 minutes and a full run takes 75 to 105 minutes, so 95 of
the 99 newest runs on `main` were cancelled and no run finished between 00:49 UTC and the change. Other branches
and pull requests still cancel the older run. `tests/test_ci_concurrency.py` fails if the setting is changed back.

**Change of 2026-12-22, second part.** Pushes to branches other than `main` no longer start a run. Before, a commit on
a branch with a pull request was tested twice, once for the push and once for the pull request (16 of 16 pull request
commits that day), while 92 jobs were waiting for a runner. **A branch without a pull request into `main` therefore
gets no automatic CI.** Open a pull request (a draft is enough), or start a run by hand:

```bash
gh workflow run ci.yml --ref my-branch   # needs write access; or Actions > CI > Run workflow > choose the branch
```

## Workflow settings

| Setting | Value | Security effect |
|---|---|---|
| `name` | `CI` | The name shown in GitHub and used in the `concurrency` group. |
| `permissions` | `contents: read` for the whole workflow | Least privilege for `GITHUB_TOKEN` (NIST SP 800-53 AC-6): no job can push, write releases, change issues or pull requests, or read packages. No job asks for more. Keep it this way; a job that needs more must ask for it in that job only. |
| `on.push.branches` | `[main]` | Pushes to `main` are tested. Other branches are tested through their pull request, or by hand; a branch without a pull request gets no automatic run (NIST SP 800-53 SA-11: a change is still tested before it is merged through a pull request, and again on `main`). Runs from branches of this repository get the read-only token above. |
| `on.pull_request.branches` | `[main]` | Pull requests into `main` are tested when they are opened, reopened or get a new commit. GitHub tests the merge of the branch with `main`, and starts no run while the pull request has a merge conflict. For a pull request from a fork, GitHub gives a read-only token and no secrets, so forked code cannot reach either. The workflow uses `pull_request`, never `pull_request_target`, which would run forked code with this repository's rights. |
| `on.workflow_dispatch` | on, no inputs | A maintainer can start a run by hand from the Actions tab, for any branch. This is how a branch without a pull request is tested. No inputs means nothing typed there reaches a shell. |
| `concurrency.group` | `ci-${{ github.workflow }}-${{ github.ref }}` | One run per branch or pull request at a time. |
| `concurrency.cancel-in-progress` | `${{ github.ref != 'refs/heads/main' }}` | `false` on `main`, `true` on every other branch and on pull requests (their ref is `refs/pull/<n>/merge`). On `main` a run that has started always finishes, so `main` keeps getting results (NIST SP 800-218 PW.8, NIST SP 800-53 SA-11); the next push waits, and a newer push takes the waiting run's place, so only the newest commit is tested next. Elsewhere a newer push cancels the older run, so runners are not held by stale runs. A cancelled run counts as not succeeded. `github.ref` is set by GitHub and only compared with a fixed text, never passed to a shell. |
| `env.CARGO_TERM_COLOR` | `always` | Coloured Cargo output in the logs. No security effect. |
| `env.RUST_BACKTRACE` | `"1"` | Rust panics print a backtrace in the CI log, which helps find failures. The logs show code paths only, no secrets, because the workflow uses no secrets. |
| `env.NEXUS_E2E_SCRATCH` | `${{ github.workspace }}/scratch/e2e_runs` | Folder for the end-to-end runs, inside the job's own workspace, so the tests write nowhere else on the runner. |
| secrets | none | No job reads a secret, so a compromised step or dependency has none to steal. |

## Jobs

| Job id | Name in GitHub | Runner | Timeout | Needs | What it runs |
|---|---|---|---|---|---|
| `rust` | Rust build & unit tests | `ubuntu-latest` | 120 min | | The lock check `cargo metadata --locked`, then `cargo fmt -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` (both fail the job since 2026-12-19), `cargo build --release --workspace`, the [golden outputs](../commands/cli-golden.md) of `nexus-sheet` and `nexus-bench` (2026-12-26), `cargo test --workspace`, the deprecated desktop crate tests (see below), then stages `nexus-proxy`, `nexus-runtime`, `nexus-ollama`, `nexus-ir` and `nexus-ternary` and uploads them as the `nexus-binaries` artifact (7 days). |
| `fuzz` | Fuzz smoke (UNX-SEC-02) | `ubuntu-latest` | 90 min | | Installs Rust nightly and `cargo-fuzz`, builds the fuzz targets with AddressSanitizer, replays the committed hostile corpus under `fuzz/corpus/` and fuzzes each target for 20 seconds. A crash, hang or sanitizer failure fails the job and uploads `fuzz/artifacts`. Not in `release-gate`'s `needs`. |
| `js` | TypeScript build & tests | `ubuntu-latest` | 20 min | | `npm ci --no-audit --no-fund`, `npm run build`, `npm test` (all root workspaces, including `deprecated/nexus-desktop`), the deprecated Electron tests, `scripts/coverage-audit.py --check`, `scripts/verify-fourth-mode-checklist.py`, and `--help` of the CLI and the benchmark runner. |
| `desktop` | NEXUS Desktop tests (claude-ui, claude-rust) | `ubuntu-24.04` | 30 min | | The tests of the default desktop app. Every step is in the next section. |
| `windows-build` | Windows TypeScript build & validation tests | `windows-latest` | 20 min | | `npm ci`, `npm run build`, `npm test`, the deprecated Electron tests in PowerShell, and the Python tests `tests.test_live_model_validation` and `tests.test_e2e_regressions`. |
| `bridge-integration` | Rust-Gateway live integration | `ubuntu-latest` | 20 min | `rust`, `js` | Builds the MCP gateway, downloads the `nexus-proxy` binary from `rust`, runs `tests/security/run_gateway_proxy_integration.mjs` and uploads its report (14 days, also on failure). |
| `e2e-validate` | E2E suite validation | `ubuntu-latest` | 10 min | | Byte-compiles the Python trees, validates the end-to-end suite structure, and runs the Track 2 converter, weight compiler and Python unit tests in a virtual environment. Last step (2026-12-22, LTX-X1): `python3 -I scripts/mend_conflicts.py --check` fails the job when a tracked text file still holds merge conflict markers ([`commands/mend-conflicts.md`](../commands/mend-conflicts.md)). |
| `e2e` | E2E tier 1 to 4 (matrix `tier: [1, 2, 3, 4]`, `fail-fast: false`) | `ubuntu-latest` | 45 min each | `rust`, `js`, `e2e-validate` | Installs Node.js, Python, Rust and the Track 2 Python packages, downloads the runtime binaries, builds the JavaScript workspaces and runs `tests/e2e/run_e2e.py --tier <n>`. Uploads the tier report and log (14 days, also on failure). |
| `container-smoke` | Container build & health smoke test | `ubuntu-latest` | 45 min | | Checks that Compose names the cloned `nexus-database` folder as a build folder, builds with `docker compose build --pull nexus-proxy`, generates a temporary token with `scripts/gen-container-token.sh` and mounts it read-only at `/run/secrets/nexus_p2p_token`, starts the image in mock mode bound to `127.0.0.1:11435` only, checks `/health`, verifies `/api/tags` returns `401` without a token and `200` with the bearer token, checks `--help` of all four binaries and Python imports, then stops the container. |
| `release-gate` | Release gate | `ubuntu-latest` | none set (GitHub's default of 360 min) | `rust`, `js`, `desktop`, `bridge-integration`, `e2e-validate`, `e2e`, `container-smoke` | Runs always (`if: always()`) and fails unless every listed job succeeded. The job results reach the shell as environment variables, not as `${{ }}` text inside the script, so no job output is pasted into shell code (CWE-78). |

## Which Rust the jobs use

Since 2026-12-22 the Rust release is pinned in one place, [`rust-toolchain.toml`](rust-toolchain.md) (1.100.1 on
that day). No job names a version of its own:

- `rust` and `e2e` still run the step `dtolnay/rust-toolchain@stable`. It installs the newest stable
  release and sets `CARGO_INCREMENTAL=0`, but every `cargo` call runs inside the checkout, where rustup takes the
  release from `rust-toolchain.toml` and downloads it first if needed. If that download fails, the step fails; no
  other compiler is used.
- `desktop` has no install step. The runner's rustup follows the same file.
- [`release.yml`](release-workflow.md) and [`workflow-v1-smoke-once.yml`](workflow-v1-smoke-workflow.md) run
  `rustup toolchain install` without a name, which installs the release of the same file.
- `fuzz` sets `RUSTUP_TOOLCHAIN: nightly` on its two fuzz steps, on purpose: `cargo fuzz` needs the nightly compiler.
- `container-smoke` builds with the Rust of the builder image in `Dockerfile`. That image is the official one of the
  pinned release, by digest; a step at the start of the build stops it when the image brings another compiler. A test in
  `e2e-validate` compares both container files with the pin on every run.

So a new clippy lint reaches CI only in the commit that raises the pin. How and how often to raise it is on the
[`rust-toolchain.toml` page](rust-toolchain.md); `python3 -I scripts/rust_toolchain.py freshness`
([command page](../commands/rust-toolchain.md)) tells when the pin is behind.

## The `desktop` job, step by step

The job was added on 2026-11-24. It runs the fast checks of NEXUS Desktop on every push to `main` and every pull request. The Tauri
app crate itself, which needs the WebKitGTK packages, is built and tested in `claude-desktop.yml`.

| Step | Setting or command | Security effect |
|---|---|---|
| Job runner | `runs-on: ubuntu-24.04` | A fixed image version instead of `ubuntu-latest`, so the job does not change when GitHub moves the `latest` label. |
| Job timeout | `timeout-minutes: 30` | A hung test does not hold a runner for hours. |
| Checkout | `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1` | Pinned to a full commit SHA, the same pin as in `claude-desktop.yml`. A moved or replaced tag cannot change the code that runs (SLSA, NIST SP 800-161 SR-3, CWE-829). |
| Checkout option | `persist-credentials: false` | The token is not kept in `.git/config` after the checkout, so later steps and the packages they run cannot push with it or read it from disk (NIST AC-6). |
| Setup Node | `actions/setup-node@949feb2413d6458794dcd2491c4babbbce0c15c1 # v7.1.0`, `node-version: "22"` | SHA-pinned like the checkout. The newest Node.js 22 meets every `engines` field (22.13 or newer for the root, `claude-ui/` and `claude-rust/`). No npm cache is used, so no cache written by another run can feed the install. |
| Install npm dependencies from the lock files | `set -euo pipefail`; `npm --prefix claude-ui ci --ignore-scripts --no-audit --no-fund`; the same for `claude-rust` | `npm ci` installs only what each lock file lists and checks every integrity hash; it fails when `package.json` and the lock file disagree. `--ignore-scripts` runs no install script from any package (CWE-829, CWE-494, SLSA build integrity). `set -euo pipefail` stops the step at the first failed command. `--no-audit --no-fund` only skip npm's network reports; the dependency audit is a separate task (see Limitations). |
| Interface type check and tests (claude-ui) | `npm --prefix claude-ui run typecheck`, then `npm --prefix claude-ui test`, under `set -euo pipefail` | Type errors and failing interface tests, including the tests of the shared security rules in `claude-ui/src/shared/`, fail the job. |
| Packaging and signing script tests (claude-rust) | `npm --prefix claude-rust test` | Tests the packaging, update signing and external signing scripts with Node.js's test runner. These scripts decide what a signed installer must contain, so a failure here is a security failure too. |
| Core crate tests and parity (claude-rust-core) | `working-directory: claude-rust`, `cargo test --locked -p claude-rust-core` | `--locked` makes Cargo refuse to change `claude-rust/Cargo.lock`, so only the locked, checksum-checked crates are built (CWE-494). The parity test checks that the Rust core gives the same answers as the TypeScript rules. The core crate has no web view dependency, so it builds without WebKitGTK. Rust comes from the runner image's `rustup`, which follows the repository's `rust-toolchain.toml` (one exact release since 2026-12-22, see [`rust-toolchain.md`](rust-toolchain.md)). |
| Golden outputs of the command line tools (nexus explain) | `python3 -I scripts/cli_golden.py --bins claude-rust/target/debug --only nexus` | Compares the report of `nexus explain` byte for byte with [`tests/golden/cli`](../commands/cli-golden.md), using the program that the step above built. Fixed command table, no shell, no network (CWE-78). |

Results of these checks measured on 2026-11-24 in the cloud, after the move (not a CI run): `claude-ui` 131 of 131
tests pass, the `claude-ui` type check is clean, the `claude-rust` script tests pass 27 of 27, and the
`claude-rust-core` Cargo tests pass (155 and 12). TODO: link the `HistoryTest/runs/...` folder of these runs here
once they are archived.

## Steps that test the deprecated desktop apps

These steps test code that gets no new features but is still in the repository. They stay until the folders under
`deprecated/` are removed; then each step is taken out in the same pull request ([`deprecated/README.md`](../../deprecated/README.md)).

| Job | Step | Command | Security effect |
|---|---|---|---|
| `rust` | cargo test deprecated desktop crates (headless) | `cargo test --manifest-path deprecated/desktop-rust/Cargo.toml` and `cargo test --manifest-path deprecated/nexus-desktop/src-tauri/Cargo.toml` | Each folder is its own Cargo workspace with its own `Cargo.lock`, outside the root workspace. The step has no `--locked`, so Cargo could update a lock file inside the runner if it were out of date; the change is not pushed (the token is read-only), but the test would then run on versions nobody reviewed. TODO(security): add `--locked`. |
| `js` | Deprecated Electron shell logic tests | `node --test deprecated/desktop-electron/test/*.test.js` | Keeps the Electron shell's IPC guard and other logic tested, so a regression there is noticed (NIST SP 800-218 RV.1). The tests use only Node.js built-in modules. |
| `js` | Unit tests | `npm test` | Includes the workspace `deprecated/nexus-desktop` (the old Studio server), which is still built and tested as a root workspace. |
| `windows-build` | Test deprecated Electron shell logic and portable builds | PowerShell: lists `deprecated/desktop-electron/test/*.test.js` with `Get-ChildItem`, passes the full paths to `node --test` and exits with `node`'s exit code | The same tests on Windows paths. Passing the list as an array, not as one string, keeps file names from being read as shell code. The explicit `exit $LASTEXITCODE` makes a failed test fail the step. |

Results measured on 2026-11-24 in the cloud after the move (not a CI run): deprecated Electron tests 84 of 84,
`deprecated/desktop-rust` 12 of 12, `deprecated/nexus-desktop/src-tauri` 2 of 2, and `npm test` after
`npm run build` passed (gateway 106, nexus-cli 9, baseline-runner 6, `deprecated/nexus-desktop` 34).
`coverage-audit.py --check` passed (31 features, 33 routes, 13 CLI commands). Older counts in the changelog and in
`HistoryTest/` were measured at the old paths (`desktop/electron/`, `desktop/rust/`, `packages/nexus-desktop/`)
and stay as they were recorded.

## Types, defaults and an annotated example

Every key in this file is a GitHub Actions workflow key. Its type, default and allowed values are the ones in
[GitHub's workflow syntax](https://docs.github.com/actions/writing-workflows/workflow-syntax-for-github-actions).
The tables above give the value this file sets. The keys this file relies on are:

| Key | Type | GitHub's default | Allowed values | Required |
|---|---|---|---|---|
| `permissions` | map of scope to `read`, `write` or `none` | the repository's default token permissions | any GitHub token scope | no (this file sets `contents: read`) |
| `concurrency.group` | string or expression | none (runs are not grouped) | any text; an expression here may use the `github`, `inputs` and `vars` contexts only | no |
| `concurrency.cancel-in-progress` | boolean or expression | `false` | `true`, `false`, or an expression that gives one of them | no (this file: `false` on `main`, `true` elsewhere) |
| `jobs.<id>.runs-on` | string or list | none | a GitHub-hosted label such as `ubuntu-24.04`, or a self-hosted label | yes |
| `jobs.<id>.timeout-minutes` | number | 360 | 1 to 360 on GitHub-hosted runners | no |
| `jobs.<id>.needs` | string or list of job ids | none | job ids in this file | no |
| `jobs.<id>.if` | expression | always run when needs succeeded | a GitHub expression | no |
| `steps[*].uses` | `owner/repo@ref` | none | a tag, branch or full commit SHA (this file's `desktop` job uses SHAs) | one of `uses` or `run` |
| `steps[*].with.persist-credentials` (checkout) | boolean | `true` | `true`, `false` | no (secure value: `false`) |
| `steps[*].working-directory` | path | the workspace root | a folder in the checkout | no |

Annotated example of the `desktop` job. The SHAs are placeholders; the real ones are in `ci.yml`:

```yaml
desktop:
  name: NEXUS Desktop tests (claude-ui, claude-rust)
  runs-on: ubuntu-24.04          # a fixed image version, not ubuntu-latest, so the job does not change by itself
  timeout-minutes: 30            # stops a hung test instead of holding a runner for 6 hours
  # No permissions key: the job inherits the workflow's read-only `contents: read` (NIST SP 800-53 AC-6).
  steps:
    - uses: actions/checkout@<40-character commit SHA> # vX.Y.Z  (a SHA cannot be moved like a tag can)
      with:
        persist-credentials: false   # the read-only token is not left on disk for later steps
    - uses: actions/setup-node@<40-character commit SHA> # vX.Y.Z
      with:
        node-version: "22"
    - run: |
        set -euo pipefail
        npm --prefix claude-ui ci --ignore-scripts --no-audit --no-fund    # lock file only, no install scripts
        npm --prefix claude-rust ci --ignore-scripts --no-audit --no-fund
    - run: npm --prefix claude-ui run typecheck && npm --prefix claude-ui test
    - run: npm --prefix claude-rust test
    - working-directory: claude-rust
      run: cargo test --locked -p claude-rust-core   # --locked: Cargo.lock is not changed
```

## Known risks and limitations

- **A branch without a pull request gets no automatic CI** (since 2026-12-22). A commit that goes from a branch straight
  to `main` without a pull request is tested on `main` only, after it is merged. Open a draft pull request, or start a
  run by hand, before merging a change that matters.
- **No run while a pull request has a merge conflict.** GitHub cannot build the merge commit that it tests, so nothing
  starts and the pull request shows no checks for the new commit
  ([GitHub: events that trigger workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)).
  An absent result is not a pass: merge `main` into the branch, solve the conflict and push.
- **Tag-pinned actions in the other jobs.** Only the `desktop` job pins its actions to full commit SHAs. The `rust`,
  `js`, `windows-build`, `bridge-integration`, `e2e-validate`, `e2e` and `container-smoke` jobs use tags:
  `actions/checkout@v4`, `actions/setup-node@v4`, `actions/setup-python@v5`, `actions/cache@v4`,
  `actions/upload-artifact@v4`, `actions/download-artifact@v4` and `dtolnay/rust-toolchain@stable`. A tag can be
  moved to other code by whoever controls that repository, and that code would then run in these jobs (CWE-829,
  SLSA, NIST SP 800-161 SR-3). `dtolnay/rust-toolchain` is a third-party action and `@stable` is a branch, not a
  release. The read-only token and the absence of secrets limit what such code could do, but it could still change
  test results and the `nexus-binaries` artifact that later jobs download. Since 2026-12-22 the compiler that builds
  is the one pinned in `rust-toolchain.toml`, not the one this step installs; the action's own code is still not
  pinned.
  TODO(security): pin every action to a full commit SHA with its tag in a comment, as the `desktop` job and
  `claude-desktop.yml` do, and keep the pins current with Dependabot or Renovate.
- **These jobs also keep the checkout token.** The other jobs do not set `persist-credentials: false`. The token is
  read-only, so it cannot push, but it stays readable on disk for the rest of the job.
  TODO(security): add `persist-credentials: false` to every checkout.
- **`release-gate` does not include `windows-build`.** Its `needs` list is `rust`, `js`, `desktop` (added
  2026-11-24), `bridge-integration`, `e2e-validate`, `e2e` and `container-smoke`. A failure in `windows-build` shows as
  a red check but does not fail the release gate. TODO: add it to `needs` and to the checked results, or require its
  check in branch protection.
- **Floating runner labels.** Most jobs use `ubuntu-latest` and `windows-latest`, which GitHub moves to newer images
  over time. A job can then change behaviour without a change to this file.
- **Installs that run package scripts.** The root installs (`npm ci --no-audit --no-fund` in `js`, `windows-build`,
  `bridge-integration` and `e2e`) do not pass `--ignore-scripts`, so install scripts of locked packages run. The
  Python installs use `pip install -r` without `--require-hashes`.
- **No dependency audit in this workflow.** `--no-audit` turns off npm's report, and no job runs `npm audit`,
  `cargo audit`, `pip-audit` or `osv-scanner`. Those scans are run and archived separately (`HistoryTest/runs/*_security-scan_*`).
- **Rust version outside the pin.** `cargo fmt` and `cargo clippy` fail the `rust` job since 2026-12-19, and the
  release they come from is pinned since 2026-12-22, and so is the builder image of the container build. The nightly
  compiler of the `fuzz` job still moves by itself, and the pin grows old unless someone raises it. The separate workflow
  ["Rust pin age"](rust-pin-age-workflow.md) checks the pin and the container files once a week.
- **Node images of the container build.** `Dockerfile` starts two stages from `node:22-bookworm-slim`, a tag that moves.
  TODO(security): pin both by digest, with a check that says when they are old.
- **Not every commit on `main` gets its own run.** While one run on `main` is running, GitHub keeps one waiting
  run and a newer push takes its place. With pushes every few minutes and runs of 75 to 105 minutes, a finished
  run covers many commits at once, so a red run does not say which commit broke it. Find it with the job log, or
  push a branch at the commit in doubt (a branch has its own group, so it runs at once). The commits in between
  show a cancelled run that never started any job.
- **A run on `main` is not stopped when a newer commit arrives.** It uses its runners to the end, up to each job's
  `timeout-minutes`. This repository is public and every job uses a standard GitHub-hosted runner, which GitHub
  does not bill for public repositories (checked 2026-12-22 in
  [GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions)); a larger
  runner or a private repository would be billed. The account's limit of jobs running at the same time still
  applies ([Actions limits](https://docs.github.com/en/actions/reference/limits)), so branch and pull request
  runs can wait longer for a runner while a run on `main` is going.
- **`fuzz` is not part of `release-gate`.** Like `windows-build`, a red `fuzz` job shows as a red check but does
  not fail the gate.
- **No Tauri app build here.** The `desktop` job tests the core crate only. The Tauri app crate and its end-to-end
  test run only in `claude-desktop.yml`, which runs on a manual start or a `desktop-v*` tag, not on every push to `main`.

## Changing it safely

1. Pin every new or changed action to a full commit SHA, with the release tag in a comment (`uses: owner/action@<40
   hex> # vX.Y.Z`). Read the SHA from the action's repository (`git ls-remote https://github.com/<owner>/<action>
   refs/tags/<tag>`) and note the date you read it.
2. Keep `permissions: contents: read` at the top. If a job needs more, add a `permissions` block to that job only and
   explain why in a comment.
3. Never add `pull_request_target` or `workflow_run` triggers that check out pull request code, and never pass
   `${{ github.event.* }}` text such as titles or branch names straight into a `run:` script; pass it through `env:`.
4. Install with `npm ci --ignore-scripts` and build with `cargo --locked` wherever the step allows it.
5. Set `persist-credentials: false` on every checkout.
6. When you add a required job, add it to `release-gate`'s `needs` and to its result check.
7. When a folder under `deprecated/` is removed, remove its steps here in the same pull request.
8. Have the owner review every change to this file, and run the workflow on a branch before merging.
9. Keep `cancel-in-progress` false for `main`. A plain `true` leaves `main` with no finished run while pushes arrive
   faster than a run takes (2026-12-22), and `queue: max` (which keeps up to 100 waiting runs) would build a line
   that never empties at that push rate. `tests/test_ci_concurrency.py` checks the setting.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `desktop` job: `npm ci` fails with `package.json and package-lock.json ... are not in sync` | The lock file of `claude-ui/` or `claude-rust/` was not updated with `package.json`. Update it locally with `npm --prefix <folder> install --ignore-scripts` and commit it in a reviewed change. |
| `desktop` job: `the lock file ... needs to be updated but --locked was passed` | `claude-rust/Cargo.lock` does not match the manifests. Update it inside `claude-rust/` and commit it; do not remove `--locked`. |
| `js` or `windows-build`: `Could not find ... desktop/electron/test` | A branch from before 2026-11-24 still uses the old path. Merge `main`; the tests are now under `deprecated/desktop-electron/test/`. |
| `rust` job: `failed to read ... deprecated/desktop-rust/Cargo.toml` | The folder was removed or renamed without removing this step. Remove the step with the folder, or fix the path. |
| `js` job: `coverage-audit.py --check` fails after moving files | `scripts/coverage-audit.py` or `docs/COVERAGE.md` still uses an old path. Fix the path in the script and run `python3 scripts/coverage-audit.py` again to regenerate the page; never edit `docs/COVERAGE.md` by hand. |
| A pushed branch shows no CI run | It has no pull request into `main` (pushes to other branches start nothing since 2026-12-22), or its pull request has a merge conflict. Open a pull request, solve the conflict, or start a run by hand with `gh workflow run ci.yml --ref <branch>`. |
| A run on a branch or pull request shows as cancelled | A newer push to the same ref started a new run and cancelled this one (`cancel-in-progress` is true there). Look at the newer run. |
| A run on `main` shows as cancelled and none of its jobs ran | It was waiting behind a run that was still going, and a newer push took its place in line. Its commit is covered by the next run that starts. Look at the newest run on `main`. |
| A run on `main` waits a long time before its first job starts | Another run on `main` is still going (a full run takes 75 to 105 minutes) and is no longer cancelled. The waiting run starts when that one ends. Do not cancel the running one to speed this up: that is how `main` lost its results before 2026-12-22. |
| No run on `main` has finished for hours | Open the Actions tab and filter by branch `main`. If every run is cancelled after a few minutes, check that `cancel-in-progress` in this file is still the expression from Workflow settings (`python3 -m unittest tests.test_ci_concurrency`). If one run has been going for over two hours, read its jobs: one of them is stuck and will stop at its `timeout-minutes`. |
| `release-gate` is green but the `windows-build` job is red | See Known risks: `release-gate` does not wait for `windows-build`. Fix the failing job before merging. |
