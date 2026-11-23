# HistoryTest: the record of every test run

This folder is the test history of the NEXUS Engine repository (the recorder `scripts/history_test.py` and these rules
are ported from the P2P-AI repository, same author). Every test run made while working on the project is kept
here with its description, commands, environment, results, full logs, the test project it started from and the
finished project it ended with, so that anyone can later go back, read it, check it and run it again.

It covers **all** testing: unit, integration, end-to-end, evals and scorecards, smoke tests, security scans (SAST,
SCA, secret, container), performance, PC/Windows batch runs, cloud runs and manual checks, whether they passed,
failed, were aborted, were flaky or turned out invalid.

**This is a development record, not a product feature.** Nothing in the NEXUS crates, npm packages, desktop apps
(`desktop/`, `claude-electron/`, `claude-rust/`, `claude-ui/`) or the engine container image reads this folder, and it is
kept out of shipped code, packages, images and installers (the root `.dockerignore` excludes it; the desktop apps
bundle only their own build output). The project instructions make archiving part of every task; this page is the
full rule set they point to.

## How to read it

- The table at the end of this page lists every run, newest first. `INDEX.csv` holds the same list for spreadsheets
  and scripts.
- Each run has one folder: `runs/<date>_<time>Z_<area>_<commit>/`. Open its `RUN.md` first.
- The commit in a run is the one the test ran on. Pull requests are squash-merged, so a run made on a work branch
  names a branch commit: find it through the branch or pull request named in `RUN.md`, not in the history of `main`.

| In a run folder | What it is |
|---|---|
| `RUN.md` | Plain-language description: what was tested and why, how it was run, results, failures and analysis, verdict, how to reproduce, and one line per file |
| `manifest.json` | The run facts in machine-readable form, the SHA-256 and size of every file in the folder, and the link to the run recorded before it |
| `command.txt` | The exact commands that were run (names of environment variables only, never their values) |
| `environment.md` | Machine type, OS, hardware, tool versions, model names, settings |
| `results/` | Machine-readable results; `summary.txt` always has the verdict, counts, exit code and duration |
| `logs/` | Full output and logs of the run (secrets and personal details blanked) |
| `projects/input/` | The test project exactly as it was given to the test |
| `projects/output/` | The finished project after the run |
| `projects/diff.patch` | Unified diff from input to output |
| `artifacts/` | Other evidence: screenshots, scan reports, SBOMs, timings |
| `NOTES.md` | Optional dated notes, follow-ups and corrections, added to and never rewritten |
| `INVALID.md` | Present only when the run was later found unreliable; says why. The run itself stays as recorded |

`<area>` in the folder name is a short tag such as `claude-ui`, `claude-electron`, `claude-rust`, `proxy`, `runtime`,
`gateway`, `packer`, `airlock`, `store`, `release`, `security-scan`.

`INDEX.csv` columns: `run_id,date_utc,area,commit,branch_or_pr,machine,verdict,passed,failed,skipped,summary`.

Verdicts: `pass`, `fail`, `partial` (some checks failed or part of the run is missing) and `invalid` (the result is
kept but must not be relied on, for example a run against a stale image).

Record types in `RUN.md`: **captured** (the recorder ran the command and saved its output), **imported** (raw logs of
a run made on another machine were copied in), **reported** (only a written report is available; the raw logs are
not in the folder, and `RUN.md` says so).

## How to check it

```
python3 scripts/history_test.py verify                    # every run, the index files and the chain
python3 scripts/history_test.py verify <run id>           # one run
python3 scripts/history_test.py verify --base origin/main # also: no earlier run was changed (append-only)
```

`verify` recomputes the SHA-256 of every file and compares it with `manifest.json`, reports missing and added files,
checks that `INDEX.csv` and the table below match the run folders, scans every stored file again for things that
look like secrets, and runs `gitleaks` when it is installed. Each manifest also names the run recorded before it
together with the checksum of that run's manifest, so rewriting an old run breaks the link kept by the next one. Two
branches may continue from the same earlier run, as Git commits do.

What this does and does not prove: the checksums and links show accidental or partial changes, and the Git history
of the repository shows who changed what and when. The records are not signed, so someone with write access to the
repository could rewrite a run together with every later manifest; compare against an older clone or a release tag
when that matters. To reproduce a result, follow "How to reproduce" in the run's `RUN.md`.

## How to add a run

Use the recorder; do not build folders by hand. Full reference: `docs/commands/history-test.md`.

```
# run a test and record it (output, exit code, counts, duration are captured)
python3 scripts/history_test.py run --area claude-ui --kind unit --title "Shared UI unit tests" \
    --what "..." --by "<task or thread>" --cwd claude-ui -- npm test

# record a run made on another machine from its logs
python3 scripts/history_test.py add --area runtime --kind e2e --machine pc --verdict pass --commit <sha> \
    --when 2026-11-11T08:45:00Z --title "..." --log <log file or folder> --source-path "<where the logs were>" \
    --input <test project> --output <finished project> --env model=<name>

# later: a note, or mark a run as unreliable (the run is kept)
python3 scripts/history_test.py note <run id> --text "..."
python3 scripts/history_test.py invalidate <run id> --reason "..."
```

## `RUN.md` template (required in every run folder)

The recorder writes it from the options you pass (`--title`, `--by`, `--what`, `--how`, `--results-text`,
`--failures`, `--reason`, `--reproduce`); fill them in so the description stands on its own.

```
# <run id> — <short title>

- **Date (UTC) / duration:**
- **Requested by / task or thread:**
- **Commit / branch / PR:**  (and the commit of the test harness if different)
- **Area / components under test:**
- **Machine:** cloud container | user PC (Windows) | CI runner | ...

## What was tested and why
## How it was run          (steps, commands, configuration, models, data)
## Results                 (passed / failed / skipped counts, scores, timings, resource use)
## Failures and analysis   (root cause; product fault vs. test-setup fault)
## Verdict: pass | fail | partial | invalid   — and the reason
## How to reproduce
## Files in this snapshot  (one line per file: what it is)
```

## Rules

- **Capture everything possible**, then redact. Full logs, inputs, outputs, configs, versions and timings are kept;
  nothing is summarized away.
- **Redact before committing** (CWE-532, CWE-200, NIST AU-9, SI-11): no secrets, tokens, API keys, private keys,
  passwords, enrollment tokens, cookies, personal data, private IPs/hostnames, or usernames in paths. They are
  replaced with `[REDACTED:<type>]`. The recorder does this for private keys, tokens, `NAME=value` secrets, cookies,
  passwords in URLs, e-mail addresses, user names in home folder paths and private IP addresses; pass
  `--redact <machine name>` for host names. Redaction is best effort: read what you commit and run
  `gitleaks detect --no-git --source HistoryTest/runs/<run>` before every commit. A run that cannot be safely
  redacted is stored as `RUN.md` + results only, with a note saying why.
- **Append-only:** never delete or rewrite past runs. Corrections go in `NOTES.md` (dated, `history_test.py note`)
  or a new run that links the old one.
- **Honesty:** results that are copied, stale, from a mismatched build, or otherwise unreliable are kept but marked
  `invalid`, with the reason: record them with `--verdict invalid --reason ...`, or mark an existing run with
  `history_test.py invalidate <run> --reason ...`, which adds `INVALID.md` and leaves every recorded file untouched.
  A run known only from a written report is recorded as **reported** and says that its raw logs are missing.
- **Integrity** (NIST AU-10): `manifest.json` lists the SHA-256 of every file recorded with the run; `NOTES.md` and
  `INVALID.md` are the two dated additions allowed afterwards. Each new manifest records the id and manifest SHA-256
  of the newest run present when it was packed, so the history forms a tamper-evident chain. Because many branches
  add runs at the same time, two runs may name the same earlier run, as Git commits do.
- **Index:** every run appears in `INDEX.csv` and in the table below. Both are generated by the recorder and never
  edited by hand. When two branches both add runs Git reports a conflict in them: take either side and run
  `python3 scripts/history_test.py index`. `verify` fails when they do not match the run folders.
- **Size:** never commit model weights, container images, `node_modules`, virtualenvs or build caches; record their
  name, version and digest instead (the recorder leaves such files out and lists their size and SHA-256 in
  `manifest.json`). Files over 50 MB go through Git LFS or external storage with their SHA-256 recorded; the
  recorder keeps the first and last part of a longer log and notes the checksum of the original. A run over 200 MB
  stops taking files.
- **Results from other machines** (for example PC batch runs) are copied in by whoever ran or collected them,
  noting the source path (`--source-path`) and the time they were collected.
- **Every report of test results** (PR description, chat reply, docs page) links its `HistoryTest/runs/...` folder.
- The archive uses the shared recorder `scripts/history_test.py`; do not build run folders by hand.

## What is not here yet

This archive starts on 2026-11-23. Earlier results of this repository are written reports, not archived runs:
`TEST_INFRA.md`, `TEST_READY.md` and the validation reports in `docs/reports/` (for example the 2026-11-21 runtime
validation, 79 of 156 checks passed). They stay where they are; a later task may import them here as **reported**
runs.

## Runs

<!-- index:start (generated by scripts/history_test.py index) -->
| Date (UTC) | Area | Commit | Verdict | Run |
|---|---|---|---|---|
| 2026-11-23 21:03:21 | history-test | `c03ea9b` | pass | [Test archive integrity and append-only check before the push](runs/2026-11-23_210321Z_history-test_c03ea9b/RUN.md) |
| 2026-11-23 21:03:11 | security-scan | `c03ea9b` | pass | [The secret-scan ignore list hides only the reviewed finding, in the branch's commits](runs/2026-11-23_210311Z_security-scan_c03ea9b/RUN.md) |
| 2026-11-23 21:03:07 | security-scan | `c03ea9b` | pass | [gitleaks over the branch's commits, with the three gateway commits](runs/2026-11-23_210307Z_security-scan_c03ea9b/RUN.md) |
| 2026-11-23 21:03:06 | security-scan | `c03ea9b` | pass | [Hidden and bidirectional characters at the records commit, with controls](runs/2026-11-23_210306Z_security-scan_c03ea9b/RUN.md) |
| 2026-11-23 20:59:20 | history-test | `ec6d3e1` | pass | [Test archive integrity and append-only check before the push](runs/2026-11-23_205920Z_history-test_ec6d3e1/RUN.md) |
| 2026-11-23 20:59:08 | security-scan | `ec6d3e1` | pass | [The secret-scan ignore list hides only the reviewed finding, in the branch's commits](runs/2026-11-23_205908Z_security-scan_ec6d3e1/RUN.md) |
| 2026-11-23 20:59:03 | security-scan | `ec6d3e1` | pass | [gitleaks over the branch's commits, with the two gateway commits](runs/2026-11-23_205903Z_security-scan_ec6d3e1-2/RUN.md) |
| 2026-11-23 20:59:03 | security-scan | `ec6d3e1` | pass | [Hidden and bidirectional characters at the hardening commit, with controls](runs/2026-11-23_205903Z_security-scan_ec6d3e1/RUN.md) |
| 2026-11-23 20:59:02 | claude-electron | `ec6d3e1` | pass | [Electron shell build at the hardening commit (same bytes as the build the smoke test ran)](runs/2026-11-23_205902Z_claude-electron_ec6d3e1/RUN.md) |
| 2026-11-23 20:59:00 | claude-electron | `ec6d3e1` | pass | [Electron main-process unit tests (104 tests)](runs/2026-11-23_205900Z_claude-electron_ec6d3e1/RUN.md) |
| 2026-11-23 20:58:59 | claude-electron | `ec6d3e1` | pass | [Electron shell type check at the hardening commit](runs/2026-11-23_205859Z_claude-electron_ec6d3e1/RUN.md) |
| 2026-11-23 20:58:47 | gateway-bundle | `ec6d3e1` | pass | [Gateway bundle script tests (9 tests)](runs/2026-11-23_205847Z_gateway-bundle_ec6d3e1/RUN.md) |
| 2026-11-23 20:53:02 | security-scan | `1a29e77` | pass | [Newest releases and deprecation notices of the 18 packages bundled into the MCP gateway](runs/2026-11-23_205302Z_security-scan_1a29e77/RUN.md) |
| 2026-11-23 20:52:20 | security-scan | `1a29e77` | invalid | [First attempt at the registry lookup of the bundled packages: the check script crashed (kept as invalid)](runs/2026-11-23_205220Z_security-scan_1a29e77/RUN.md) |
| 2026-11-23 20:51:38 | claude-electron | `1a29e77` | pass | [Electron build script refusal tests (development run before the commit)](runs/2026-11-23_205138Z_claude-electron_1a29e77/RUN.md) |
| 2026-11-23 20:51:20 | gateway-bundle | `1a29e77` | pass | [Gateway bundle script tests (development run before the commit)](runs/2026-11-23_205120Z_gateway-bundle_1a29e77/RUN.md) |
| 2026-11-23 20:48:01 | claude-electron | `1a29e77` | pass | [Electron smoke test with the bundled MCP gateway (20 checks)](runs/2026-11-23_204801Z_claude-electron_1a29e77-2/RUN.md) |
| 2026-11-23 20:48:01 | claude-electron | `1a29e77` | pass | [Electron shell build with the MCP gateway bundle in build/gateway](runs/2026-11-23_204801Z_claude-electron_1a29e77/RUN.md) |
| 2026-11-23 20:47:59 | claude-electron | `1a29e77` | pass | [Electron main-process unit tests (102 tests)](runs/2026-11-23_204759Z_claude-electron_1a29e77/RUN.md) |
| 2026-11-23 20:47:58 | claude-electron | `1a29e77` | pass | [Electron shell type check with the gateway changes](runs/2026-11-23_204758Z_claude-electron_1a29e77/RUN.md) |
| 2026-11-23 20:47:38 | claude-rust | `1a29e77` | pass | [Tauri end-to-end test of the real window with the bundled MCP gateway, release build (27 checks)](runs/2026-11-23_204738Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:44:17 | claude-rust | `1a29e77` | pass | [claude-rust release build (Linux)](runs/2026-11-23_204417Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:44:09 | claude-rust | `1a29e77` | pass | [claude-rust Tauri app unit tests (11 tests)](runs/2026-11-23_204409Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:44:04 | claude-rust | `1a29e77` | pass | [claude-rust parity tests against the TypeScript rules (10 tests)](runs/2026-11-23_204404Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:44:03 | claude-rust | `1a29e77` | pass | [claude-rust core crate unit tests (101 tests)](runs/2026-11-23_204403Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:44:00 | claude-rust | `1a29e77` | pass | [clippy with warnings as errors on the claude-rust workspace](runs/2026-11-23_204400Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:43:59 | claude-rust | `1a29e77` | pass | [rustfmt check of the claude-rust workspace](runs/2026-11-23_204359Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:43:58 | security-scan | `1a29e77` | pass | [Dependency advisories: the 18 packages bundled into the MCP gateway and the desktop lockfiles](runs/2026-11-23_204358Z_security-scan_1a29e77/RUN.md) |
| 2026-11-23 20:43:57 | claude-rust | `1a29e77` | pass | [MCP gateway bundle build (18 locked packages) beside the claude-rust release binary](runs/2026-11-23_204357Z_claude-rust_1a29e77/RUN.md) |
| 2026-11-23 20:40:54 | claude-electron | `a3e23c3` | pass | [Electron supervisor tests after the utility-process exit fix (development run before the commit)](runs/2026-11-23_204054Z_claude-electron_a3e23c3/RUN.md) |
| 2026-11-23 20:32:56 | claude-electron | `a3e23c3` | pass | [Electron smoke test with the bundled MCP gateway, after the PID fix (development run before the commit)](runs/2026-11-23_203256Z_claude-electron_a3e23c3/RUN.md) |
| 2026-11-23 20:31:00 | claude-electron | `a3e23c3` | fail | [Electron smoke test with the bundled MCP gateway (development run before the commit)](runs/2026-11-23_203100Z_claude-electron_a3e23c3/RUN.md) |
| 2026-11-23 20:18:07 | history-test | `f28c843` | pass | [Test archive check after the last note, before the push](runs/2026-11-23_201807Z_history-test_f28c843/RUN.md) |
| 2026-11-23 20:17:40 | history-test | `f28c843` | pass | [Test archive integrity and append-only check before the push](runs/2026-11-23_201740Z_history-test_f28c843/RUN.md) |
| 2026-11-23 20:17:35 | security-scan | `f28c843` | pass | [gitleaks over the branch's commits after the doc fixes](runs/2026-11-23_201735Z_security-scan_f28c843-2/RUN.md) |
| 2026-11-23 20:17:35 | security-scan | `f28c843` | pass | [Hidden and bidirectional characters after the doc fixes, with controls](runs/2026-11-23_201735Z_security-scan_f28c843/RUN.md) |
| 2026-11-23 20:16:36 | history-test | `0a5d877` | pass | [Test archive integrity and append-only check before the commit](runs/2026-11-23_201636Z_history-test_0a5d877/RUN.md) |
| 2026-11-23 20:12:31 | security-scan | `0a5d877` | pass | [gitleaks over the branch's commits with and without the ignore list: only the reviewed finding?](runs/2026-11-23_201231Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:08:18 | security-scan | `0a5d877` | pass | [Hidden and bidirectional characters, fixed scanner with controls, four archived scanner copies known](runs/2026-11-23_200818Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:01:52 | security-scan | `0a5d877` | pass | [gitleaks over the parity folder without the ignore list: only the reviewed finding?](runs/2026-11-23_200152Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:01:51 | security-scan | `0a5d877` | pass | [gitleaks over the parity folder with the ignore list](runs/2026-11-23_200151Z_security-scan_0a5d877-2/RUN.md) |
| 2026-11-23 20:01:51 | security-scan | `0a5d877` | fail | [Hidden and bidirectional characters, with the two archived scanner copies as known files](runs/2026-11-23_200151Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:00:23 | history-test | `0a5d877` | pass | [Test archive integrity check with gitleaks](runs/2026-11-23_200023Z_history-test_0a5d877/RUN.md) |
| 2026-11-23 20:00:22 | security-scan | `0a5d877` | fail | [Hidden and bidirectional characters in the desktop apps, docs, scripts and archive](runs/2026-11-23_200022Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:00:18 | security-scan | `0a5d877` | fail | [gitleaks without the ignore list: only the reviewed finding?](runs/2026-11-23_200018Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:00:14 | security-scan | `0a5d877` | pass | [gitleaks over the branch's commits](runs/2026-11-23_200014Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:00:13 | security-scan | `0a5d877` | pass | [osv-scanner over the three desktop lockfiles: only the accepted Rust advisories?](runs/2026-11-23_200013Z_security-scan_0a5d877/RUN.md) |
| 2026-11-23 20:00:00 | gateway-bundle | `1a29e77` | invalid | [Development checks of the MCP gateway bundle work that were not archived when they ran](runs/2026-11-23_200000Z_gateway-bundle_1a29e77/RUN.md) |
| 2026-11-23 19:32:43 | claude-rust | `6845144` | pass | [Tauri end-to-end test of the real window, release build (26 checks)](runs/2026-11-23_193243Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:30:03 | history-test | `6845144` | pass | [Test archive integrity check on a Windows checkout (34 runs)](runs/2026-11-23_193003Z_history-test_6845144/RUN.md) |
| 2026-11-23 19:30:03 | claude-ui | `6845144` | pass | [claude-ui install and build on Windows (needed by the claude-rust build)](runs/2026-11-23_193003Z_claude-ui_6845144/RUN.md) |
| 2026-11-23 19:30:03 | claude-rust | `6845144` | pass | [Parity fixtures keep LF and are up to date on a Windows checkout](runs/2026-11-23_193003Z_claude-rust_6845144-5/RUN.md) |
| 2026-11-23 19:30:03 | claude-rust | `6845144` | pass | [claude-rust release build (Windows)](runs/2026-11-23_193003Z_claude-rust_6845144-4/RUN.md) |
| 2026-11-23 19:30:03 | claude-rust | `6845144` | pass | [clippy with warnings as errors on the claude-rust workspace on Windows](runs/2026-11-23_193003Z_claude-rust_6845144-3/RUN.md) |
| 2026-11-23 19:30:03 | claude-rust | `6845144` | pass | [claude-rust workspace tests on Windows (112 tests)](runs/2026-11-23_193003Z_claude-rust_6845144-2/RUN.md) |
| 2026-11-23 19:30:03 | claude-rust | `6845144` | pass | [rustfmt check of the claude-rust workspace on Windows](runs/2026-11-23_193003Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:41 | claude-rust | `6845144` | pass | [claude-rust release build (Linux)](runs/2026-11-23_192941Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:23 | claude-rust | `6845144` | pass | [Tauri end-to-end test of the real window, debug build (26 checks)](runs/2026-11-23_192923Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:15 | claude-rust | `6845144` | pass | [claude-rust debug build (Linux)](runs/2026-11-23_192915Z_claude-rust_6845144-2/RUN.md) |
| 2026-11-23 19:29:15 | claude-rust | `6845144` | pass | [Parity fixtures are up to date with the TypeScript generator](runs/2026-11-23_192915Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:14 | claude-rust | `6845144` | pass | [rustfmt check of the claude-rust workspace](runs/2026-11-23_192914Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:13 | claude-rust | `6845144` | pass | [clippy with warnings as errors on the claude-rust workspace](runs/2026-11-23_192913Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:11 | claude-rust | `6845144` | pass | [claude-rust Tauri app unit tests (11 tests)](runs/2026-11-23_192911Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:10 | claude-rust | `6845144` | pass | [claude-rust parity tests against the TypeScript rules (10 tests)](runs/2026-11-23_192910Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:29:09 | claude-rust | `6845144` | pass | [claude-rust core crate unit tests (99 tests)](runs/2026-11-23_192909Z_claude-rust_6845144/RUN.md) |
| 2026-11-23 19:22:39 | security-scan | `4eeb097` | pass | [No hidden or reordering characters in claude-rust](runs/2026-11-23_192239Z_security-scan_4eeb097/RUN.md) |
| 2026-11-23 19:22:35 | security-scan | `4eeb097` | pass | [gitleaks over the branch's commits](runs/2026-11-23_192235Z_security-scan_4eeb097/RUN.md) |
| 2026-11-23 19:22:34 | security-scan | `4eeb097` | partial | [osv-scanner on claude-rust/Cargo.lock](runs/2026-11-23_192234Z_security-scan_4eeb097/RUN.md) |
| 2026-11-23 19:20:33 | claude-rust | `4eeb097` | fail | [Tauri end-to-end test of the real window, release build (26 checks)](runs/2026-11-23_192033Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:15:23 | claude-rust | `4eeb097` | pass | [claude-rust release build (Linux)](runs/2026-11-23_191523Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:13:23 | claude-rust | `4eeb097` | fail | [Tauri end-to-end test of the real window, debug build (26 checks)](runs/2026-11-23_191323Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:13:13 | claude-rust | `4eeb097` | pass | [claude-rust debug build (Linux)](runs/2026-11-23_191313Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:13:11 | claude-rust | `4eeb097` | pass | [App icons match their SVG source](runs/2026-11-23_191311Z_claude-rust_4eeb097-2/RUN.md) |
| 2026-11-23 19:13:11 | claude-rust | `4eeb097` | pass | [Parity fixtures are up to date with the TypeScript generator](runs/2026-11-23_191311Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:13:10 | claude-rust | `4eeb097` | pass | [rustfmt check of the claude-rust workspace](runs/2026-11-23_191310Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:13:07 | claude-rust | `4eeb097` | pass | [clippy with warnings as errors on the claude-rust workspace](runs/2026-11-23_191307Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:12:57 | claude-rust | `4eeb097` | pass | [claude-rust Tauri app unit tests (11 tests)](runs/2026-11-23_191257Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:12:56 | claude-rust | `4eeb097` | pass | [claude-rust parity tests against the TypeScript rules (10 tests)](runs/2026-11-23_191256Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:12:55 | claude-rust | `4eeb097` | pass | [claude-rust core crate unit tests (98 tests)](runs/2026-11-23_191255Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:06:17 | claude-ui | `4eeb097` | pass | [claude-ui install, build and unit tests on Windows (88 tests)](runs/2026-11-23_190617Z_claude-ui_4eeb097/RUN.md) |
| 2026-11-23 19:06:17 | claude-rust | `4eeb097` | fail | [Parity fixtures are up to date with the TypeScript generator, on a Windows checkout](runs/2026-11-23_190617Z_claude-rust_4eeb097-6/RUN.md) |
| 2026-11-23 19:06:17 | claude-rust | `4eeb097` | pass | [claude-rust release build (Windows)](runs/2026-11-23_190617Z_claude-rust_4eeb097-5/RUN.md) |
| 2026-11-23 19:06:17 | claude-rust | `4eeb097` | fail | [clippy with warnings as errors on the claude-rust workspace on Windows](runs/2026-11-23_190617Z_claude-rust_4eeb097-4/RUN.md) |
| 2026-11-23 19:06:17 | claude-rust | `4eeb097` | fail | [claude-rust workspace tests on Windows, all test binaries (110 of 111)](runs/2026-11-23_190617Z_claude-rust_4eeb097-3/RUN.md) |
| 2026-11-23 19:06:17 | claude-rust | `4eeb097` | fail | [claude-rust workspace tests on Windows (stopped at the first failing test binary)](runs/2026-11-23_190617Z_claude-rust_4eeb097-2/RUN.md) |
| 2026-11-23 19:06:17 | claude-rust | `4eeb097` | pass | [rustfmt check of the claude-rust workspace on Windows](runs/2026-11-23_190617Z_claude-rust_4eeb097/RUN.md) |
| 2026-11-23 19:06:17 | claude-electron | `4eeb097` | pass | [claude-electron install, build and unit tests on Windows (96 passed, 4 skipped)](runs/2026-11-23_190617Z_claude-electron_4eeb097/RUN.md) |
| 2026-11-23 17:29:29 | claude-rust | `e5b8dde` | pass | [Parity fixtures are up to date with the TypeScript generator](runs/2026-11-23_172929Z_claude-rust_e5b8dde-2/RUN.md) |
| 2026-11-23 17:29:29 | claude-rust | `e5b8dde` | pass | [rustfmt check of the claude-rust workspace](runs/2026-11-23_172929Z_claude-rust_e5b8dde/RUN.md) |
| 2026-11-23 17:29:24 | claude-rust | `e5b8dde` | pass | [clippy with warnings as errors on the claude-rust core crate](runs/2026-11-23_172924Z_claude-rust_e5b8dde/RUN.md) |
| 2026-11-23 17:29:16 | claude-rust | `e5b8dde` | pass | [claude-rust parity tests against the TypeScript rules (10 tests, 2,000+ cases)](runs/2026-11-23_172916Z_claude-rust_e5b8dde/RUN.md) |
| 2026-11-23 17:29:06 | history-test | `e5b8dde` | pass | [Recorder self-tests with cargo test counting (20 tests)](runs/2026-11-23_172906Z_history-test_e5b8dde/RUN.md) |
| 2026-11-23 17:29:06 | claude-rust | `e5b8dde` | pass | [claude-rust core crate unit tests (91 tests)](runs/2026-11-23_172906Z_claude-rust_e5b8dde/RUN.md) |
| 2026-11-23 17:24:08 | claude-electron | `3e7f10c` | pass | [Electron shell type check after the Rust-port fixes](runs/2026-11-23_172408Z_claude-electron_3e7f10c/RUN.md) |
| 2026-11-23 17:24:01 | claude-electron | `3e7f10c` | pass | [Electron main-process unit tests after the fixes found by the Rust port (100 tests)](runs/2026-11-23_172401Z_claude-electron_3e7f10c/RUN.md) |
| 2026-11-23 15:36:39 | security-scan | `d0a5f67` | pass | [gitleaks over HistoryTest/ before committing the docs-step runs](runs/2026-11-23_153639Z_security-scan_d0a5f67/RUN.md) |
| 2026-11-23 15:35:52 | claude-electron | `7071daf` | invalid | [Development checks of the Electron shell that were not archived when they ran](runs/2026-11-23_153552Z_claude-electron_7071daf/RUN.md) |
| 2026-11-23 15:35:29 | security-scan | `d0a5f67` | pass | [gitleaks over the branch commits (origin/main..HEAD) after the docs commit](runs/2026-11-23_153529Z_security-scan_d0a5f67/RUN.md) |
| 2026-11-23 15:35:20 | security-scan | `d0a5f67` | pass | [Hidden Unicode scan (bidi controls, separators, zero-width, BOM)](runs/2026-11-23_153520Z_security-scan_d0a5f67/RUN.md) |
| 2026-11-23 15:35:03 | claude-ui | `d0a5f67` | pass | [Shared UI unit tests after the proxy guide corrections](runs/2026-11-23_153503Z_claude-ui_d0a5f67/RUN.md) |
| 2026-11-23 15:34:50 | claude-electron | `d0a5f67` | pass | [Electron unit tests after the docs change (escaped bidi test)](runs/2026-11-23_153450Z_claude-electron_d0a5f67/RUN.md) |
| 2026-11-23 15:15:17 | security-scan | `e5cadeb` | pass | [gitleaks over HistoryTest/ before committing the Electron runs](runs/2026-11-23_151517Z_security-scan_e5cadeb/RUN.md) |
| 2026-11-23 15:15:16 | security-scan | `e5cadeb` | pass | [gitleaks over the branch commits (origin/main..HEAD)](runs/2026-11-23_151516Z_security-scan_e5cadeb/RUN.md) |
| 2026-11-23 15:15:02 | security-scan | `e5cadeb` | pass | [osv-scanner of claude-electron/package-lock.json against OSV.dev](runs/2026-11-23_151502Z_security-scan_e5cadeb-2/RUN.md) |
| 2026-11-23 15:15:02 | security-scan | `e5cadeb` | pass | [npm audit of claude-electron/package-lock.json (all severities)](runs/2026-11-23_151502Z_security-scan_e5cadeb/RUN.md) |
| 2026-11-23 15:13:46 | claude-electron | `e5cadeb` | pass | [Headless Electron smoke test of the built app (19 checks)](runs/2026-11-23_151346Z_claude-electron_e5cadeb/RUN.md) |
| 2026-11-23 15:13:45 | claude-electron | `e5cadeb` | pass | [Electron shell type check and bundle (with umask 077)](runs/2026-11-23_151345Z_claude-electron_e5cadeb/RUN.md) |
| 2026-11-23 15:07:02 | claude-electron | `7071daf` | pass | [Electron shell type check and bundle](runs/2026-11-23_150702Z_claude-electron_7071daf/RUN.md) |
| 2026-11-23 15:07:01 | claude-ui | `7071daf` | pass | [Shared UI type check and production build (for the Electron shell)](runs/2026-11-23_150701Z_claude-ui_7071daf/RUN.md) |
| 2026-11-23 15:06:59 | claude-ui | `7071daf` | pass | [Shared UI unit tests after the bridge follow-ups](runs/2026-11-23_150659Z_claude-ui_7071daf/RUN.md) |
| 2026-11-23 15:06:38 | claude-electron | `7071daf` | pass | [Electron main-process unit tests (96 tests)](runs/2026-11-23_150638Z_claude-electron_7071daf/RUN.md) |
| 2026-11-23 14:40:00 | claude-electron | `f244495` | invalid | [Manual check: Chromium spell-check dictionary download at start-up (net log)](runs/2026-11-23_144000Z_claude-electron_f244495/RUN.md) |
| 2026-11-23 13:58:03 | security-scan | `5900045` | pass | [gitleaks over HistoryTest/ before committing the shared UI runs](runs/2026-11-23_135803Z_security-scan_5900045-2/RUN.md) |
| 2026-11-23 13:58:03 | security-scan | `5900045` | pass | [gitleaks over the branch commits (origin/main..HEAD)](runs/2026-11-23_135803Z_security-scan_5900045/RUN.md) |
| 2026-11-23 13:58:02 | security-scan | `5900045` | pass | [osv-scanner of claude-ui/package-lock.json against OSV.dev](runs/2026-11-23_135802Z_security-scan_5900045/RUN.md) |
| 2026-11-23 13:58:01 | security-scan | `5900045` | pass | [npm audit of claude-ui/package-lock.json (all severities)](runs/2026-11-23_135801Z_security-scan_5900045/RUN.md) |
| 2026-11-23 13:54:10 | claude-ui | `5900045` | pass | [Shared UI smoke test in Chromium, light and dark (57 checks, axe-core WCAG 2.x A/AA)](runs/2026-11-23_135410Z_claude-ui_5900045-2/RUN.md) |
| 2026-11-23 13:54:10 | claude-ui | `5900045` | pass | [Colour contrast of the light and dark theme tokens (WCAG 2.2 AA)](runs/2026-11-23_135410Z_claude-ui_5900045/RUN.md) |
| 2026-11-23 13:54:08 | claude-ui | `5900045` | pass | [Shared UI type check and production build](runs/2026-11-23_135408Z_claude-ui_5900045/RUN.md) |
| 2026-11-23 13:54:07 | history-test | `5900045` | pass | [Recorder self-test after porting it to nexus-engine (19 tests)](runs/2026-11-23_135407Z_history-test_5900045/RUN.md) |
| 2026-11-23 13:54:07 | claude-ui | `5900045` | pass | [Shared UI unit tests (86): validator, routes, approvals, audit chain, links, Markdown, launch plans, bridges](runs/2026-11-23_135407Z_claude-ui_5900045/RUN.md) |
<!-- index:end -->
