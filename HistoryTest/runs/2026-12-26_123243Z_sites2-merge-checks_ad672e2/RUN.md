# 2026-12-26_123243Z_sites2-merge-checks_ad672e2 — sites2 prototype: every quick check with the note about the alpha above the download button, before main was merged agai

- **Date (UTC) / duration:** 2026-12-26T12:32:43Z / 35.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** ad672e23131f0a06f61145263c38bc7e4540c7f9 / PR 529
- **Area / components under test:** sites2-merge-checks (other test)
- **Machine:** cloud container

## What was tested and why

The sites2 checks and the steps of GitHub Actions that a docs and static-site change can affect, on the commit that moved the note on what to know first above the download button. New since run 2026-12-22_180341Z_sites2-merge-checks_b230668: check.mjs refuses a page that links the release before that note, test-check.mjs has a broken copy for it, and the browser suite checks every jump inside a page.

## How it was run

artifacts/checks.sh ran on a clean checkout of the commit, in four groups that do not depend on each other and ran at the same time (command.txt). It prints "exit <n>" and the seconds after each command and does not stop at a failure. logs/ has the whole output of each group. The Rust and TypeScript builds and the tests that start a compiled binary are not part of this run: this branch changes no Rust or TypeScript file. This record was written after the commands had finished, from their output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

17 of 17 commands exited 0 in 35 s. sites2: media.py, 26 items up to date. build.mjs, 5 files up to date, 16 test runs cited. check.mjs, all checks passed, 12,949 single checks. test-check.mjs, 61 of 61. Preview server: 404 for src/facts.mjs, src/media.json, tools/check.mjs, README.md and .generated.json, 200 for the home page. Repository: docs-tests.py 6 of 6; E2E suite validation; roadmap inventory check, 761 documents; coverage audit, 38 features and 565 routes; fourth-mode checklist; 0 files with conflict markers; no plain-HTTP address outside this computer, and its 5 unit tests; compileall. unittest discover, 311 tests OK, 6 skipped. Converter tests 12 of 12 and weight compiler tests 3 of 3.

passed 17, failed 0, skipped 0; duration 35.0 s.

## Failures and analysis

None in this run. Lines that begin with "FAIL ::" in logs/unit.log are messages that the unit tests provoke on purpose; the suite ended with OK.

## Verdict: pass

All seventeen commands exited 0.

## How to reproduce

On this commit, from the repository root, run the commands in command.txt. artifacts/checks.sh is the script that was used: it expects the repository at the path in its cd line and a Python virtual environment with numpy at the path in its venv group. Needs Node.js 22, Python 3.11 or newer with Pillow from sites2/tools/requirements.txt, curl and git.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/checks.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec/docs.log`: log of the run
- `logs/rec/site.log`: log of the run
- `logs/rec/unit.log`: log of the run
- `logs/rec/venv.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_123243Z_sites2-merge-checks_ad672e2`
