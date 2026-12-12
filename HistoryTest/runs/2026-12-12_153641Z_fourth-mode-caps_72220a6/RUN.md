# 2026-12-12_153641Z_fourth-mode-caps_72220a6 — XIV engine columns on slices/pin + linearize-ssm

- **Date (UTC) / duration:** 2026-12-12T15:36:41Z / 430.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 72220a6d1e99630fba05121572a01c0bb81dddfb / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Domain XIV engine columns 6/8/14/16/17/19 on the runtime grid after adding endpoints 3 (slices/pin) and 39 (convert/linearize-ssm); plus the layer suite and proxy router_builds.

## How it was run

cargo test, targeted test files, cloud container (Linux)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 36, failed 0, skipped 0 (tests); exit code 0; duration 430.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_153641Z_fourth-mode-caps_72220a6`
