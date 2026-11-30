# 2026-11-29_122147Z_grow_b2856d6 — PC phase 2: 14B Qwen2.5 Coder/Instruct growth answer probe

- **Date (UTC) / duration:** 2026-11-29T12:21:47Z / not recorded
- **Requested by / task or thread:** grow-nxm-models thread
- **Commit / branch / PR:** b2856d6 / claude/project-thread-jh4n8n
- **Area / components under test:** grow (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

On the owner's Windows PC (outputs on A:), grow 14B models from Ollama's qwen2.5-coder:14b and qwen2.5:14b blobs and measure them with the 8-question llama-server probe (tests/real/production/live_grow_probe.py), to find why the phase 1 mixed MoE gave garbage.

## How it was run

nexus-runtime grow (release, built on the PC from commit b2856d6) with four plans: d1 MoE Coder base, experts Coder+Instruct, k2; d2 MoE Coder base, experts Instruct+Instruct; d3 MoE Instruct base, experts Instruct+Coder, k1; d4 widen Coder 0.5 + Instruct 0.5. Probe: llama-server CPU, greedy, n_predict 16. Results relayed by the Remote Control session; raw logs stay on the PC under A:\nexus-tests\grow.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Parents: Coder 8/8, Instruct 7/8. d1 0/8 (re-encoded blk.5/7/8/10.ffn_down_exps Q6_K+Q4_K -> Q8_0). d2 0/8. d3 0/8. d4 0/8. Diagnosis (cloud follow-up 2026-11-29_122136Z run): the two models' weights are unrelated (cosine about 0.45-0.52), so any mix fails; quantisation re-encoding was ruled out (same-model Q4_K_M+Q8_0 MoE scored 4.49 vs parent 4.64). Fix: kinship check in commit a7a823f.

passed 2, failed 4, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

Mixed growth of unrelated models produces garbage; expected after diagnosis, fixed by refusing such plans.

## How to reproduce

Check out commit `b2856d6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_122147Z_grow_b2856d6`
