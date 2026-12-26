# 2026-12-26_124456Z_sites2-merge-checks_f8af1e9 — sites2 prototype: the docs checks again after the page from main was linked from the roadmap

- **Date (UTC) / duration:** 2026-12-26T12:44:56Z / 20.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** f8af1e9c74cbd63d09d60d529642dcdcfc50e043 / PR 529
- **Area / components under test:** sites2-merge-checks (other test)
- **Machine:** cloud container

## What was tested and why

The group of repository docs checks in which run 2026-12-26_124227Z_sites2-merge-checks_dd6b0e8 had one failure. Since that run only docs pages, the two generated roadmap lists and HistoryTest/ changed, so the other three groups of that run (sites2, unit tests, converter and schema tests) were not repeated.

## How it was run

artifacts/checks.sh docs ran on a clean checkout of the commit. It prints "exit <n>" and the seconds after each command and does not stop at a failure. This record was written after the commands had finished, from their output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

9 of 9 commands exited 0 in 20 s: docs-tests.py 6 of 6; E2E suite validation; roadmap inventory check, 771 documents; coverage audit, 38 features and 586 routes; fourth-mode checklist; 0 files with conflict markers; no plain-HTTP address outside this computer, and its 5 unit tests; compileall.

passed 9, failed 0, skipped 0; duration 20.0 s.

## Failures and analysis

None.

## Verdict: pass

All nine commands exited 0.

## How to reproduce

On this commit, from the repository root, run the commands in command.txt. artifacts/checks.sh is the script that was used: it expects the repository at the path in its cd line. Needs Python 3.11 or newer and git.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/checks.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec/docs.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_124456Z_sites2-merge-checks_f8af1e9`
