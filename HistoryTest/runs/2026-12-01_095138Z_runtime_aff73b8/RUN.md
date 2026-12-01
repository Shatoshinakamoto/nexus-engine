# 2026-12-01_095138Z_runtime_aff73b8 — nexus-runtime full suite after batched DeepSeek/MoE prefill

- **Date (UTC) / duration:** 2026-12-01T09:51:38Z / 223.4 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-4 batched MLA/MoE prefill)
- **Commit / branch / PR:** aff73b87d3929335481dd6df93643779fbd2d1ac (plus uncommitted changes) / claude/project-thread-hn5ooy
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Whole nexus-runtime crate after forward_batch_layers learned MLA attention and sparse MoE (plain MoE models now also prefill batched).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 900, failed 4, skipped 3 (tests); exit code 101; duration 223.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `aff73b87d392` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_095138Z_runtime_aff73b8`
