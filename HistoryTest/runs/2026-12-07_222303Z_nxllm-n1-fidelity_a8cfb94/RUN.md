# 2026-12-07_222303Z_nxllm-n1-fidelity_a8cfb94 — NXLLM N1 fidelity report: Qwen2.5-0.5B Q8_0 GGUF -> Q8_0 / Q4_0 / ternary-hybrid / ternary-all

- **Date (UTC) / duration:** 2026-12-07T22:23:03Z / 194.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a8cfb94003acba6efe31428941ca37a6649d4a72 (plus uncommitted changes) / not recorded
- **Area / components under test:** nxllm-n1-fidelity (bench test)
- **Machine:** cloud container

## What was tested and why

Weight cosine/MSE from nexus-ollama compile, perplexity over 512 tokens of a public-domain passage, decode tok/s (median of 3, 128 tokens), 4 vCPU

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 194.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a8cfb94003ac` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/fid.json`: result file
- `results/fid.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_222303Z_nxllm-n1-fidelity_a8cfb94`
