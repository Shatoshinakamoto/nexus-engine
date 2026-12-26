# 2026-12-22_180341Z_sites2-merge-checks_b230668 — sites2 prototype: the quick checks again after the merge of main at 3b12ce30

- **Date (UTC) / duration:** 2026-12-22T18:03:41Z / 24.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** b230668c4007e0bdc51826846cf45054f39f25ff / PR 529
- **Area / components under test:** sites2-merge-checks (other test)
- **Machine:** cloud container

## What was tested and why

The same seventeen commands as run 2026-12-22_180005Z_sites2-merge-checks_5abb68b, repeated right before the push on the next merge of main (3b12ce30: six more commits about streamed tool calls in the runtime and the child-safety word list, with their docs and test runs).

## How it was run

artifacts/checks.sh of run 2026-12-22_180005Z_sites2-merge-checks_5abb68b ran on a clean checkout of the merge commit, in four groups at the same time (command.txt). logs/ has the whole output of each group. The browser suite was not run again: no file in sites2/ has changed since run 2026-12-22_180042Z_sites2-browser_5abb68b (133 of 133). This record was written after the commands had finished, from their output.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

17 of 17 commands exited 0 in 24 s. build.mjs, 5 files up to date, 15 test runs cited. check.mjs, all checks passed. test-check.mjs, 57 of 57. docs-tests.py 6 of 6. Roadmap inventory check, 756 documents. unittest discover, 311 tests OK, 6 skipped. Converter tests 12 of 12 and weight compiler tests 3 of 3.

passed 17, failed 0, skipped 0; duration 24.0 s.

## Failures and analysis

None in this run. Lines that begin with "FAIL ::" in logs/unit.log are messages that the unit tests provoke on purpose; the suite ended with OK.

## Verdict: pass

All seventeen commands exited 0.

## How to reproduce

On this commit, from the repository root, run the commands in command.txt. The script that was used is artifacts/checks.sh in HistoryTest/runs/2026-12-22_180005Z_sites2-merge-checks_5abb68b.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec2/docs.log`: log of the run
- `logs/rec2/site.log`: log of the run
- `logs/rec2/unit.log`: log of the run
- `logs/rec2/venv.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_180341Z_sites2-merge-checks_b230668`
