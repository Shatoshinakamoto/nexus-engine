# 2026-12-22_153000Z_bench_da3b86c — Own-model scoring, swarm-work and the Hugging Face job again, after the three failures of 2026-12-22_151529Z_bench_da3b8

- **Date (UTC) / duration:** 2026-12-22T15:30:00Z / 230.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** da3b86cbc2a6097bc5bfeada23a29c88073bcd27 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (e2e test)
- **Machine:** cloud container

## What was tested and why

NBS-56: three checks of nexus-p2p-network with the strict nexus-bench. They failed before for reasons outside nexus-bench: own-model scoring with only 2 questions (the model answered both, so no floor lay above its score), swarm-work because both jobs were seen in the same second (the queue then starts with the smaller id), and Hugging Face answered HTTP 429 right after another check had downloaded packs

## How it was run

scripts/real/nbs_own_score_e2e.sh and nbs_swarm_work_e2e.sh with the corrected scripts, nbs_hf_runner_e2e.sh unchanged, with their default number of questions; gateway, p2pbench and p2pnode built from nexus-p2p-network bce0201cf; real Qwen2.5-0.5B Q4_K_M and a downloaded SmolLM2-135M

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (packages); exit code 1; duration 230.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

scripts/real/<name>.sh of nexus-p2p-network with the environment named in its header

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_153000Z_bench_da3b86c`
