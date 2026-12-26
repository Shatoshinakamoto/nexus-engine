# 2026-12-26_174318Z_distil_d615c74 — Distillation and LoRA records: one release for the command and the desktop

- **Date (UTC) / duration:** 2026-12-26T17:43:18Z / 13.9 s
- **Requested by / task or thread:** Plan autonomous decentralized distillation training
- **Commit / branch / PR:** d615c747e78d1463e76e15b505d675792600419e / not recorded
- **Area / components under test:** distil (unit test)
- **Machine:** cloud container

## What was tested and why

The whole nexus-distil package after LTS-8: the choice of a provider and the sealed release are one library function.

## How it was run

cargo test, debug profile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 103, failed 0, skipped 0 (tests); exit code 0; duration 13.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d615c747e78d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_174318Z_distil_d615c74`
