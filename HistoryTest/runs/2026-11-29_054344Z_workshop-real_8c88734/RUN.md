# 2026-11-29_054344Z_workshop-real_8c88734 — Workshop + detection on real SmolLM2 weights (12 checks)

- **Date (UTC) / duration:** 2026-11-29T05:43:44Z / 8.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8c88734f24e56e02dabf436fe5705ddda7273524 / claude/project-thread-yvsmdq
- **Area / components under test:** workshop-real (e2e test)
- **Machine:** cloud container

## What was tested and why

Fuse, convert, chat, note, Model Card, detection of the converted .nxm (MA-19), provenance

## How it was run

NEXUS_REAL_MODELS exported; tsx tests/real/desktop/workshop_real_contract.ts target/release/nexus-runtime

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 8.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8c88734f24e5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_054344Z_workshop-real_8c88734`
