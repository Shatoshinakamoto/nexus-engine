# 2026-12-22_064448Z_share_8a5871e — CSH-22 model licence rules and size limits

- **Date (UTC) / duration:** 2026-12-22T06:44:48Z / 175.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 8a5871e10e7e46337d120ddcb9b79c2b0d17f254 / not recorded
- **Area / components under test:** share (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-share licence.rs (registry lookup, notice file, pointer-only, may_seed, limits_for), pack gate, CLI seed refusal, runtime seed/fetch wiring

## How it was run

cargo tests (nexus-share lib, runtime share_community_lab) + CLI check script on a tiny GGUF

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 70, failed 0, skipped 0 (tests); exit code 0; duration 175.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash /tmp/csh22/run.sh (script text in NOTES)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_064448Z_share_8a5871e`
