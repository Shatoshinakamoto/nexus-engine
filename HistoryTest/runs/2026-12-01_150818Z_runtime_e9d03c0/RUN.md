# 2026-12-01_150818Z_runtime_e9d03c0 — Regression after merging main: nexus-ollama all tests, nexus-runtime lib + related integration tests

- **Date (UTC) / duration:** 2026-12-01T15:08:18Z / 182.8 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-3, NRT-4, NRT-7)
- **Commit / branch / PR:** e9d03c095c74b16573379d0bef39d6a31f38c11b / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Main (43 commits) merged into the branch with Gated DeltaNet, prefetch opt-in and the diffusion skip hook; checks the merged tree before the PR.

## How it was run

Real Qwen3.5-0.8B Q8_0 GGUF via NEXUS_REAL_QWEN35_GGUF; other real-model tests skip.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 944, failed 0, skipped 3 (tests); exit code 0; duration 182.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e9d03c095c74` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_150818Z_runtime_e9d03c0`
