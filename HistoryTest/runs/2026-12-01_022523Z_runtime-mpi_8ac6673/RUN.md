# 2026-12-01_022523Z_runtime-mpi_8ac6673 — Real models follow an injected user turn (MPI-1/MPI-2)

- **Date (UTC) / duration:** 2026-12-01T02:25:23Z / 18.6 s
- **Requested by / task or thread:** MPI-mid-prompt-injection
- **Commit / branch / PR:** 8ac6673bf55eb796352040ca473aa76ee31bd0d0 (plus uncommitted changes) / claude/project-thread-i2euww
- **Area / components under test:** runtime-mpi (e2e test)
- **Machine:** cloud container

## What was tested and why

Real GGUF models loaded directly (no conversion): Granite 4.0 H 350M (hybrid Mamba-2, Granite template), Gemma 3 270M (Gemma template), Qwen 2.5 0.5B Q8_0 zero-copy and Q4_K_M transcoded (ChatML). Each counts to 40; after 14 tokens a user turn 'Stop counting now. Reply with only the word DONE.' is injected with the model's own markers; pass = reply contains DONE. Also checks marker text in content adds no stop token.

## How it was run

NEXUS_REAL_INJECT_MODELS=<4 GGUF paths from scripts/real/fetch_models.py> cargo test --release -p nexus-runtime --test mpi_inject_real -- --nocapture

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 18.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8ac6673bf55e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_022523Z_runtime-mpi_8ac6673`
