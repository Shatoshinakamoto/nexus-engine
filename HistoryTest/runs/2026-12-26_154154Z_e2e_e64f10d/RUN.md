# 2026-12-26_154154Z_e2e_e64f10d — E2E tiers 1 and 2 and the Python tests before the merge of the LoRA service

- **Date (UTC) / duration:** 2026-12-26T15:41:54Z / 92.8 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** e64f10dd0a01933680ce8f6d75d7fdf56a1aa01f / not recorded
- **Area / components under test:** e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

The parts of CI that read documents, headers and the built programs, on the merged state.

## How it was run

debug builds of nexus-proxy, nexus-runtime, nexus-ir and nexus-ternary; Python 3.11 with the weight compiler's packages

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 338, failed 0, skipped 4 (tests); exit code 0; duration 92.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e64f10dd0a01` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_154154Z_e2e_e64f10d`
