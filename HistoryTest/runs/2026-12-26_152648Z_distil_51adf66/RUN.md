# 2026-12-26_152648Z_distil_51adf66 — After the merge of main: nexus-distil, nexus-share, nexus-detect, nexus-bench and the runtime programs around LoRA jobs 

- **Date (UTC) / duration:** 2026-12-26T15:26:48Z / 358.8 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** 51adf66dd1b855c3ae5c3570dffc0f40c27a02cc / not recorded
- **Area / components under test:** distil (unit test)
- **Machine:** cloud container

## What was tested and why

The state that goes to main: the crates this change edits or that read the licence table, and the runtime test programs where this change and main's request gate meet.

## How it was run

cargo test, debug profile; nexus-database at its main

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2381, failed 0, skipped 23 (tests); exit code 0; duration 358.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `51adf66dd1b8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_152648Z_distil_51adf66`
