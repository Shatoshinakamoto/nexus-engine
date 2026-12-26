# 2026-12-22_180005Z_sites2-merge-checks_5abb68b — sites2 prototype: every quick check after the corrected statements and the merge of main at bddc814b

- **Date (UTC) / duration:** 2026-12-22T18:00:05Z / 30.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** 5abb68b15c07d12486d613ebd88909c5d388fcdc / PR 529
- **Area / components under test:** sites2-merge-checks (other test)
- **Machine:** cloud container

## What was tested and why

The sites2 checks and the steps of GitHub Actions that a docs and static-site change can affect, before the push. New since run 2026-12-22_125709Z_sites2-merge-checks_e3cdb87: the pages were corrected (alpha 4 and its known fault, the build steps, one download section), check.mjs refuses a release link without the note on what to know first, and main gained the check for plain-HTTP addresses (scripts/check_local_http.py), which the js job runs.

## How it was run

artifacts/checks.sh ran on a clean checkout of the merge commit, in four groups that do not depend on each other and ran at the same time (command.txt). It prints "exit <n>" and the seconds after each command and does not stop at a failure. logs/ has the whole output of each group. The Rust and TypeScript builds and the tests that start a compiled binary are not part of this run: this branch changes no Rust or TypeScript file. This record was written after the commands had finished, from their output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

17 of 17 commands exited 0 in 30 s. sites2: media.py, 26 items up to date. build.mjs, 5 files up to date, 15 test runs cited. check.mjs, all checks passed, 12,915 single checks; one link to release v0.1.0-alpha.4, beside the note. test-check.mjs, 57 of 57 (the clean copy accepted, 55 broken copies refused, the pages still up to date in a grown copy of the repository). Preview server: 404 for src/facts.mjs, src/media.json, tools/check.mjs, README.md and .generated.json, 200 for the home page. Repository: docs-tests.py 6 of 6; E2E suite validation; roadmap inventory check; coverage audit, 38 features and 561 routes; fourth-mode checklist; 0 files with conflict markers; no plain-HTTP address outside this computer, and its 5 unit tests; compileall. unittest discover, 311 tests OK, 6 skipped. Converter tests 12 of 12 and weight compiler tests 3 of 3.

passed 17, failed 0, skipped 0; duration 30.0 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_180005Z_sites2-merge-checks_5abb68b`
