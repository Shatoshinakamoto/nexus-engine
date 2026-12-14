# 2026-12-13_070003Z_nti120-real-ollama_b89fb1f — NTI-120 real Ollama registry pull by name (all-minilm:22m)

- **Date (UTC) / duration:** 2026-12-13T07:00:03Z / 5.9 s
- **Requested by / task or thread:** thread Add LM Studio-style model management (NTI-120)
- **Commit / branch / PR:** b89fb1f885eef13645f3d5aa02a458394525f8b7 / not recorded
- **Area / components under test:** nti120-real-ollama (integration test)
- **Machine:** cloud container

## What was tested and why

Pull a small public Ollama model by exact name from registry.ollama.ai, check SHA-256 against the layer digest, refuse a wrong digest

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 5.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `b89fb1f885ee` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_070003Z_nti120-real-ollama_b89fb1f`
