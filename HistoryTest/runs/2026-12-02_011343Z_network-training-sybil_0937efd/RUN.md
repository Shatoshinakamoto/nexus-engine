# 2026-12-02_011343Z_network-training-sybil_0937efd — NT-10 Sybil lab negative control (re-run)

- **Date (UTC) / duration:** 2026-12-02T01:13:43Z / 12.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 0937efd / claude/project-thread-ys5ujq
- **Area / components under test:** network-training-sybil (integration test)
- **Machine:** cloud container

## What was tested and why

The same Sybil lab with the strict-minority rule removed (all six waiting new signers admitted) must be dragged against the honest direction

## How it was run

negative_control.sh: patches a temporary copy, runs the lab, restores the sources; exit 0 when the lab fails as expected

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 0; duration 12.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `0937efd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/negative_control.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_011343Z_network-training-sybil_0937efd`
