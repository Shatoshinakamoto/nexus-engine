# 2026-12-22_091428Z_distil_3229993 — nexus-distil: choice, licence rule, overlap check, signed records and ledger

- **Date (UTC) / duration:** 2026-12-22T09:14:28Z / 1.2 s
- **Requested by / task or thread:** DST-1..4, DST-6, LTS-1
- **Commit / branch / PR:** 32299934c1f784a63b461274ec121130705e74e0 / claude/project-thread-tt1cxu
- **Area / components under test:** distil (unit test)
- **Machine:** cloud container

## What was tested and why

Unit and command tests of crates/nexus-distil: proof per question, thresholds, licence table, forged, changed, forked and oversized records, private data rule for LoRA jobs, merge in any order.

## How it was run

Debug build on 4 cloud cores.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 52, failed 0, skipped 0 (tests); exit code 0; duration 1.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `32299934c1f7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_091428Z_distil_3229993`
