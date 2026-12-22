# 2026-12-22_151529Z_bench_da3b86c — Checks with a real model and the five checks of nexus-p2p-network, on the strict nexus-bench command line (NBS-56)

- **Date (UTC) / duration:** 2026-12-22T15:15:29Z / 726.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** da3b86cbc2a6097bc5bfeada23a29c88073bcd27 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

NBS-56: p2pbench, the gateway and their check scripts pass only options that nexus-bench takes; judge runner, adapters (GSM8K, MATH-500, BBH, IFEval), Hugging Face jobs, provider jobs, own-model scoring, swarm relay and swarm work give the results they expect. Also the checks changed in this commit (pack, score, adapters)

## How it was run

Qwen2.5-0.5B-Instruct Q4_K_M on nexus-runtime (CPU), two checks at a time; gateway, node and p2pbench built from nexus-p2p-network main; a downloaded SmolLM2-135M for the Hugging Face check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 21, failed 0, skipped 0 (tests); exit code 1; duration 726.1 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

scripts/real/<name>.sh with the environment named in its header

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_151529Z_bench_da3b86c`
