# 2026-12-07_214541Z_runtime-dedup_a9de22c — RTM-12 identical tensor bytes across the cloud model files (9 GGUF)

- **Date (UTC) / duration:** 2026-12-07T21:45:41Z / 9.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a9de22cece63ffd3a889b7b3a8ebc308d8dda39c / not recorded
- **Area / components under test:** runtime-dedup (bench test)
- **Machine:** cloud container

## What was tested and why

SHA-256 per tensor over 9 GGUF files (SmolLM2 Q4_K_M/Q8_0/F16, Qwen2.5 0.5B Q4_K_M/Q8_0, Qwen3.5 0.8B, Granite 4 1B/tiny, Phi-4-mini); gate: build loader dedup only if >= 5 %

## How it was run

target/release/examples/tensor_dedup --json <models dir>

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 9.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a9de22cece63` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_214541Z_runtime-dedup_a9de22c`
