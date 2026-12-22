# 2026-12-22_153554Z_bench_da3b86c — Hugging Face job of nexus-p2p-network with the strict nexus-bench, provider waits when Hugging Face says too many reques

- **Date (UTC) / duration:** 2026-12-22T15:35:54Z / 233.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** da3b86cbc2a6097bc5bfeada23a29c88073bcd27 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

NBS-56: the check that failed in 2026-12-22_153000Z_bench_da3b86c with HTTP 429. p2pbench now waits as long as Hugging Face's answer says (at most 5 minutes, twice) instead of giving the shard back at once

## How it was run

scripts/real/nbs_hf_runner_e2e.sh of nexus-p2p-network with its default 8 questions; p2pbench built from bce0201cf plus the change named above; a downloaded SmolLM2-135M

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 233.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

scripts/real/nbs_hf_runner_e2e.sh of nexus-p2p-network with the environment named in its header

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_153554Z_bench_da3b86c`
