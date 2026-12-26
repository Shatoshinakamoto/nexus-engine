# Root desktop commands - `npm run desktop:test`, `make desktop` and the other desktop targets

**Purpose.** These are the short commands in the repository root that test and start the desktop apps, so that no one
has to remember the folder of each app. Since 2026-11-24 the default desktop app is **NEXUS Desktop**: the React
interface in `claude-ui/` and the Tauri 2 app in `claude-rust/` (feature page
[`docs/features/claude-desktop.md`](../features/claude-desktop.md), command page [`claude-rust.md`](claude-rust.md)).
The older desktop apps moved to `deprecated/` on the same day at the owner's request
([`deprecated/README.md`](../../deprecated/README.md)). The commands without `deprecated` in their name run NEXUS
Desktop. The commands with `deprecated` in their name run the old Electron shell's tests, which are kept until that
shell is removed.

The commands are defined in two files:
- the `scripts` section of the root `package.json` (`npm run ...`);
- the root `Makefile` (`make ...`).

**Synopsis.**

```
npm run desktop:test                # tests of claude-ui, then the packaging and signing script tests of claude-rust
npm run desktop:deprecated:test     # logic tests of the deprecated Electron shell
make desktop-test                   # the same tests as npm run desktop:test, after a dependency check
make desktop                        # builds the interface and starts NEXUS Desktop
make desktop-deprecated-test        # the same tests as npm run desktop:deprecated:test
```

Run every command from the repository root.

**Privileges.** An ordinary user for every command, never root and never `sudo` (least privilege, CWE-250,
NIST SP 800-53 AC-6). None of them needs administrator rights: the tests write only to temporary folders and to the
repository, and NEXUS Desktop binds every service it starts to 127.0.0.1 and opens no port of its own. Running them
as root would give any code in the tested packages, the build or the app full control of the machine, and would
leave root-owned files in `node_modules/` and `target/` that the ordinary user can no longer change. The Makefile
says this for `make desktop` in a `SECURITY:` comment.

## Prerequisites

Install the interface and packaging dependencies once, and again after every change to a lock file. `make desktop-install`
runs exactly these two commands:

```bash
npm --prefix claude-ui ci --ignore-scripts
npm --prefix claude-rust ci --ignore-scripts
```

`npm ci` installs exactly the versions in each folder's `package-lock.json` and checks their integrity hashes.
`--ignore-scripts` runs no install script from any package (CWE-829), which is how CI installs them too.
`claude-ui/` and `claude-rust/` each have their own lock file; they are not npm workspaces of the root
`package.json`, so the root `npm ci` does not install them.

Other needs:
- Node.js 22.13 or newer, in the 23 line 23.4 or newer, for every folder: from these versions on `node:sqlite`, which
  the MCP gateway needs, works without a flag. CI uses Node.js 22.
- For `make desktop` only: Rust 1.92 or newer and, on Linux, the WebKitGTK 4.1 development files. The full list is
  under "Build requirements" in [`claude-rust.md`](claude-rust.md).
- The deprecated Electron tests need only Node.js. They use Node.js built-in modules and the files under
  `deprecated/desktop-electron/`, and no installed package.

## Commands

| Command | Defined in | What it runs, exactly | Exit code |
|---|---|---|---|
| `npm run desktop:test` | `package.json` | `npm --prefix claude-ui test && npm --prefix claude-rust test`. The first part runs the interface tests (`tsx --import ./tests/support/register.mjs --test tests/*.test.ts` in `claude-ui/`). The second part runs the packaging and signing script tests (`node --test tests/scripts/signing.test.mjs tests/scripts/update-signing.test.mjs tests/scripts/external-signing.test.mjs` in `claude-rust/`). Because of `&&`, the second part runs only when the first passes. | 0 when both pass; otherwise the non-zero code of the first part that failed (npm returns 1 for a failed script) |
| `npm run desktop:deprecated:test` | `package.json` | `node --test deprecated/desktop-electron/test/*.test.js`: the logic tests of the deprecated Electron "Command Center" shell (features F-29 to F-31). | 0 when all pass, 1 when a test fails |
| `make desktop-install` | `Makefile` | `npm --prefix claude-ui ci --ignore-scripts --no-audit --no-fund` and the same for `claude-rust`: installs exactly what each lock file lists, with integrity hashes, and runs no install scripts (CWE-829). Needs network access to the npm registry. | 0 on success; 2 when an install fails |
| `make desktop-test` | `Makefile` | First checks that `claude-ui/node_modules` and `claude-rust/node_modules` exist; when they do not, it prints `desktop dependencies missing: run 'make desktop-install'` and stops. Then `npm --prefix claude-ui test` and `npm --prefix claude-rust test`, the same tests as `npm run desktop:test`. `make test` also runs this target, after `test-rust` and `test-js`, and then `desktop-deprecated-test`. | 0 when all pass; 2 when the check or a test fails (make reports the failed recipe line and exits 2) |
| `make desktop` | `Makefile` | A check that `claude-ui/node_modules` exists (else it prints `interface dependencies missing: run 'make desktop-install'`), then `npm --prefix claude-ui run build` (type check and build of the interface into `claude-ui/dist/`, which Tauri embeds), then `cd claude-rust && cargo run --locked -p claude-rust`, which builds the debug app and starts it with the default data folder. `--locked` makes Cargo refuse to change `claude-rust/Cargo.lock`. | 0 after a normal quit of the app; 2 when the check, the build or the app fails |
| `make desktop-deprecated-test` | `Makefile` | `node --test deprecated/desktop-electron/test/*.test.js`, the same tests as `npm run desktop:deprecated:test`. | 0 when all pass, 2 when a test fails |

The commands take no flags or options of their own. To pass options, run the underlying command directly, for
example `npm --prefix claude-ui test` or, for app options such as `--nexus-data-dir=<absolute path>`,
`cd claude-rust && cargo run --locked -p claude-rust -- --nexus-data-dir="$(mktemp -d)"` (see
[`claude-rust.md`](claude-rust.md#options-of-the-app)).

The `make` targets are listed in `make help`. They are `.PHONY`, so make always runs them and never treats a file of
the same name as up to date.

## Third-party commands used

| Command and flags | Used by | What the flags do | Notes |
|---|---|---|---|
| `npm --prefix <folder> test` | `desktop:test`, `desktop-test` | `--prefix` runs the `test` script of the `package.json` in that folder, as if npm were started there. | [npm run](https://docs.npmjs.com/cli/commands/npm-run-script), [npm folders](https://docs.npmjs.com/cli/configuring-npm/folders) |
| `npm --prefix claude-ui run build` | `desktop` | Runs the interface's `build` script. | [`claude-ui.md`](claude-ui.md) |
| `npm --prefix <folder> ci --ignore-scripts` | prerequisite | `ci` installs exactly the locked versions and fails when `package.json` and the lock file disagree; `--ignore-scripts` runs no package install script. `--no-audit --no-fund` (used in CI) only skip network reports. | [npm ci](https://docs.npmjs.com/cli/commands/npm-ci). Do not drop `--ignore-scripts`: an install script runs with the user's full rights. |
| `node --test <files>` | `desktop:deprecated:test`, `desktop-deprecated-test`, and the `claude-rust` test script | Runs the files with the Node.js test runner and prints TAP. The shell expands the `*.test.js` pattern. | [Node.js test runner](https://nodejs.org/api/test.html) |
| `cargo run --locked -p claude-rust` | `desktop` | `-p` picks the app package of the `claude-rust/` workspace; `--locked` refuses any change to `Cargo.lock`. App options go after `--`. | [cargo run](https://doc.rust-lang.org/cargo/commands/cargo-run.html) |

## Environment variables

None of these commands reads an environment variable of its own. The tools they start read their usual ones (for
example `PATH`, npm's `npm_config_*` settings and Cargo's `CARGO_*` settings). NEXUS Desktop, started by
`make desktop`, reads the variables listed under "Environment variables" in [`claude-rust.md`](claude-rust.md);
several of them are marked there as dangerous and must not be set for a normal start.

## Output

- `npm run desktop:test` and `make desktop-test`: the interface tests and the claude-rust script tests print TAP
  (`ok 1 - ...`, `not ok 2 - ...`) and a summary with the counts of tests, passes and failures for each part.
- `npm run desktop:deprecated:test` and `make desktop-deprecated-test`: TAP and one summary for the Electron tests.
- `make desktop`: the interface build output, the Cargo build output, then the app's own messages on standard error
  while the window is open.
- Nothing is written outside the repository except the test runners' temporary folders and, for `make desktop`, the
  app's data folder.

## Examples

```bash
# Basic: install the dependencies once, then run the NEXUS Desktop tests.
npm --prefix claude-ui ci --ignore-scripts
npm --prefix claude-rust ci --ignore-scripts
npm run desktop:test

# Common: the same through make, and the old Electron shell's tests before removing or changing anything there.
make desktop-test
make desktop-deprecated-test

# Start NEXUS Desktop from the repository root (an ordinary user, never sudo).
make desktop

# Advanced: start it on a throw-away data folder instead of the default one.
npm --prefix claude-ui run build
D="$(mktemp -d)" && (cd claude-rust && cargo run --locked -p claude-rust -- --nexus-data-dir="$D")

# Advanced: archive a test run in HistoryTest, as CLAUDE.md section 9 requires.
python3 scripts/history_test.py run --area claude-ui --kind unit --title "NEXUS Desktop tests" \
  --what "..." --how "..." -- npm run desktop:test
```

## Security notes

- **Least privilege:** run as an ordinary user (CWE-250, NIST AC-6); see Privileges above.
- **Locked dependencies:** the prerequisite installs use `npm ci --ignore-scripts` and `make desktop` uses
  `cargo run --locked`, so only code pinned in a lock file, with checked hashes, is installed or built (CWE-494,
  CWE-829, SLSA build integrity, NIST SP 800-218 PS.3).
- **Fail closed:** `make desktop-test` and `make desktop` stop with a message when the interface dependencies are
  missing, rather than running an incomplete test or build. `desktop:test` uses `&&`, so a failed interface test
  is never hidden by a passing second part.
- **Deprecated code:** the Electron shell gets no new features, but its tests still run here and in CI so a security
  problem there is still noticed (NIST SP 800-218 RV.1). Nothing under `deprecated/` is shipped
  ([`deprecated/README.md`](../../deprecated/README.md)).

## Results

Measured on 2026-11-24 in the cloud, after the move to `deprecated/`:

| Command or test group | Result |
|---|---|
| `claude-ui` tests (first part of `desktop:test`) | 131 of 131 pass |
| `claude-ui` type check (`npm --prefix claude-ui run typecheck`, run in CI, not by these commands) | clean |
| `claude-rust` script tests (second part of `desktop:test`) | 27 of 27 pass |
| Deprecated Electron tests (`desktop:deprecated:test`) | 84 of 84 pass |

Older counts in the changelog and in `HistoryTest/` were measured at the old paths (`desktop/electron/` and
`packages/nexus-desktop/`). They stay as they were recorded.

TODO: link the `HistoryTest/runs/...` folder of the 2026-11-24 runs here once they are archived.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `desktop dependencies missing: run 'make desktop-install'` or `interface dependencies missing: run 'make desktop-install'` | `claude-ui/node_modules` or `claude-rust/node_modules` is missing. Run `make desktop-install`, then the target again. |
| `sh: 1: tsx: not found` or `Cannot find package` during `desktop:test` | The interface dependencies are missing or out of date. Run `npm --prefix claude-ui ci --ignore-scripts`. |
| `npm ci` fails with `package.json and package-lock.json ... are not in sync` | The lock file does not match `package.json`. Update the lock file in a reviewed change; do not switch to `npm install` in CI. |
| `npm ERR! code EBADENGINE` or a test that needs a newer Node.js | Node.js is older than the `engines` field asks for. Install Node.js 22.13 or newer. |
| `Could not find test files` or `ENOENT ... desktop/electron/test` | An old script or note still uses the path from before 2026-11-24. The Electron tests are now in `deprecated/desktop-electron/test/`; see the table in [`deprecated/README.md`](../../deprecated/README.md). |
| `make desktop`: `the lock file ... needs to be updated but --locked was passed` | `claude-rust/Cargo.lock` does not match the manifests. Update it in a reviewed change (`cargo update -p <crate>` inside `claude-rust/`), never by dropping `--locked`. |
| `make desktop`: `Package webkit2gtk-4.1 was not found` or another build error | The build requirements are missing. See the troubleshooting table in [`claude-rust.md`](claude-rust.md#troubleshooting). |
| Permission errors in `node_modules/` or `target/` | A command was once run with `sudo`. Give the folders back to your user (`sudo chown -R "$USER": claude-ui/node_modules claude-rust/node_modules claude-rust/target`) and run the commands as yourself from now on. |
