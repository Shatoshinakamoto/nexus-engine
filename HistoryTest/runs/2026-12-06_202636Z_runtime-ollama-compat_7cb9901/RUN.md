# 2026-12-06_202636Z_runtime-ollama-compat_7cb9901 — Ollama compatibility for direct-load models

- **Date (UTC) / duration:** 2026-12-06T20:26:36Z / 1.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7cb990188a76bebee59f3bd595ccec0f1ed82f34 / not recorded
- **Area / components under test:** runtime-ollama-compat (integration test)
- **Machine:** cloud container

## What was tested and why

/api/show for a direct-load GGUF (family, context length, capabilities, no absolute path), 404 for an unknown name, /api/generate without a prompt loads (done_reason load, model in /api/ps), keep_alive 0 unloads, a real prompt still generates. Plus the server unit tests.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 50, failed 0, skipped 0 (tests); exit code 0; duration 1.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7cb990188a76` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_202636Z_runtime-ollama-compat_7cb9901`
