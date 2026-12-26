# 2026-12-26_124227Z_sites2-merge-checks_dd6b0e8 — sites2 prototype: every quick check after the merge of main at fcc34471 (218 commits); one docs page from main was not i

- **Date (UTC) / duration:** 2026-12-26T12:42:27Z / 31.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** dd6b0e860e7e96e6d45e0d6578b3bb82d206eca9 / PR 529
- **Area / components under test:** sites2-merge-checks (other test)
- **Machine:** cloud container

## What was tested and why

The sites2 checks and the steps of GitHub Actions that a docs and static-site change can affect, after main was merged into the branch and the desktop page was corrected. New since run 2026-12-26_123243Z_sites2-merge-checks_ad672e2: the check of the workflow-v1 JSON Schema and its fixtures, a job that GitHub Actions gained on main.

## How it was run

artifacts/checks.sh ran on a clean checkout of the commit, in four groups that do not depend on each other and ran at the same time (command.txt). It prints "exit <n>" and the seconds after each command and does not stop at a failure. logs/ has the whole output of each group. The Rust and TypeScript builds and the tests that start a compiled binary are not part of this run: this branch changes no Rust or TypeScript file. This record was written after the commands had finished, from their output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

17 of 18 commands exited 0 in 31 s. sites2: media.py, 26 items up to date. build.mjs, 5 files up to date, 16 test runs cited. check.mjs, all checks passed, 12,949 single checks; the pages quote 2,800+ test runs and 220+ feature pages. test-check.mjs, 61 of 61. Preview server: 404 for src/facts.mjs, src/media.json, tools/check.mjs, README.md and .generated.json, 200 for the home page. Repository: docs-tests.py 5 of 6 (see below); E2E suite validation; roadmap inventory check, 770 documents; coverage audit, 38 features and 586 routes; fourth-mode checklist; 0 files with conflict markers; no plain-HTTP address outside this computer, and its 5 unit tests; compileall. unittest discover, 341 tests OK, 6 skipped. Converter tests 12 of 12 and weight compiler tests 3 of 3. Workflow-v1 schema valid, 1 positive fixture accepted, 4 negative fixtures and duplicate keys rejected.

passed 17, failed 1, skipped 0; duration 31.0 s.

## Failures and analysis

scripts/docs-tests.py (not part of GitHub Actions): master_roadmap_index_check found that docs/security/runtime-flags-settings-inventory.md is not linked from the roadmap. The page came with main (pull request 579, commit aabdf6eb), not with this branch, and no index named it. It is linked from docs/roadmap/MASTER-UNIFIED-ROADMAP.md and docs/README.md in the next commit. Lines that begin with "FAIL ::" in logs/unit.log are messages that the unit tests provoke on purpose; the suite ended with OK.

## Verdict: partial

Every check of the prototype and every step taken from GitHub Actions passed; one repository docs check failed because of a page from main.

## How to reproduce

On this commit, from the repository root, run the commands in command.txt. artifacts/checks.sh is the script that was used: it expects the repository at the path in its cd line and a Python virtual environment with numpy and jsonschema 4.25.1 at the path in its venv group. Needs Node.js 22, Python 3.11 or newer with Pillow from sites2/tools/requirements.txt, curl and git.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_124227Z_sites2-merge-checks_dd6b0e8`
