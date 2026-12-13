# 2026-12-12_235623Z_explain-diff-study_5473750 — NTI-53 held-out check: outline v2 marks (checked/reached/assumed/unexplained) vs mutants on the NTI-58 diff 8439687e

- **Date (UTC) / duration:** 2026-12-12T23:56:23Z / 342.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5473750dc4a9beaffe702039f35bb9ba46efa183 / not recorded
- **Area / components under test:** explain-diff-study (eval test)
- **Machine:** cloud container

## What was tested and why

Out-of-sample check of the v2 outline (the reached mark was added after the first run): every checked symbol plus 10 seeded others of the NTI-58 commit, one panic mutant each, cargo test -p nexus-catdb

## How it was run

throw-away git worktree at 8439687e; file restored after each mutant

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 342.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5473750dc4a9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/8439687e.v2.json`: other evidence
- `artifacts/8439687e.v2.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/mut-8439687e.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_235623Z_explain-diff-study_5473750`
