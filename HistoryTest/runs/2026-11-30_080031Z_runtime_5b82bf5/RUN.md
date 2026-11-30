# 2026-11-30_080031Z_runtime_5b82bf5 — Post-merge suite for PR #338 (sweep modes) on top of main 702e873

- **Date (UTC) / duration:** 2026-11-30T08:00:31Z / not recorded
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 5b82bf55a3b9832efc155af80050a135ac758153 (plus uncommitted changes) / PR #338
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test for nexus-runtime and nexus-ollama after merging main (NRT-1, NT-01, NT-03a) into the sweep-modes branch; docs-tests and roadmap inventory check

## How it was run

cargo test -q -p nexus-runtime -p nexus-ollama; python3 -I scripts/docs-tests.py; python3 -I scripts/master-roadmap-inventory.py --check

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

927 passed, 0 failed, 6 ignored; docs-tests 6/6 PASS; inventory check PASS

passed 927, failed 0, skipped 6.

## Failures and analysis

None recorded.

## Verdict: pass

Re-verify after resolving merge conflicts (main.rs CLI arms, changelog, security log)

## How to reproduce

git checkout the merge commit, run the commands above

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/merge-test.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_080031Z_runtime_5b82bf5`
