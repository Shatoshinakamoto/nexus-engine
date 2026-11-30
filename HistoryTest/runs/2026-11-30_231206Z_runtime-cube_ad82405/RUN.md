# 2026-11-30_231206Z_runtime-cube_ad82405 — RCR-4 post-rebase on main with direct model loading (#364): injection + cube + regression

- **Date (UTC) / duration:** 2026-11-30T23:12:06Z / 39.0 s
- **Requested by / task or thread:** thread: Plan Rubik's Cube runtime for all models
- **Commit / branch / PR:** ad8240579f00cfb5a1818e87e42339fef7c11136 / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

Same suite as 2026-11-30_230537Z after rebasing RCR-4 onto main that now includes direct model loading (PR #364).

## How it was run

NEXUS_REAL_CHATML_MODEL=<qwen2.5-0.5b q8 .nexus>; cargo test --release -p nexus-runtime --lib and the integration tests listed in command.txt

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 836, failed 0, skipped 6 (tests); exit code 0; duration 39.0 s.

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
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_231206Z_runtime-cube_ad82405`
