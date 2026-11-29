# 2026-11-29_052545Z_workshop-real_8c2f38b — Workshop requests on real SmolLM2 weights: fuse, convert, chat, note, provenance

- **Date (UTC) / duration:** 2026-11-29T05:25:45Z / 7.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8c2f38baae4626123eb424737e3013f162cbbb31 / claude/project-thread-yvsmdq
- **Area / components under test:** workshop-real (e2e test)
- **Machine:** cloud container

## What was tested and why

The exact request bodies and routes the desktop Workshop now sends (unxModels.ts + endpoints.ts) against the release nexus-runtime with real SmolLM2-135M-Instruct Q8_0 and Q4_K_M GGUF files

## How it was run

NEXUS_REAL_MODELS exported; tsx tests/real/desktop/workshop_real_contract.ts target/release/nexus-runtime (models from scripts/real/fetch_models.py; weights not archived)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 7.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8c2f38baae46` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_052545Z_workshop-real_8c2f38b`
