# 2026-12-26_175528Z_runtime_920c0dd — Sweep, runtime and loading rows: measurements and full local replay of the checks

- **Date (UTC) / duration:** 2026-12-26T17:55:28Z / not recorded
- **Requested by / task or thread:** Finish engine sweep and runtime rows
- **Commit / branch / PR:** 920c0ddff2c5bdf4b28c5d94bc4edea3a9bbad8f / not recorded
- **Area / components under test:** runtime (eval test)
- **Machine:** cloud container

## What was tested and why

The rows SWP, RCR, RTM, NFL and LAT that were open on 2026-12-26: does each change help on real models, and do all GitHub Actions checks pass on the code merged with main.

## How it was run

Cloud box, 4 vCPU, 15 GB, no GPU. Models: Qwen2.5 0.5B and Coder 1.5B, SmolLM2 135M, Granite 3.1 1B MoE, Granite 4.0 H 1B, whisper tiny. Memory limits with a cgroup. LiveCodeBench v6 through scripts/lcb/nexus_lcb.py. The three-answer LiveCodeBench run shared the box with builds, so only its scores are used, not its time. Measurements were taken before the merge with main, the checks after it.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

RTM-10: 8 sessions on 4,096 shared tokens 297.2 to 146.2 ms per step, bit-identical. SWP-R6: 25% of the pages, 23 of 24 answers the same, 1.15 to 1.22x. RCR-7: 1,565 / 782 / 391 MiB read per token for 1 / 2 / 4 sessions. RTM-13: pass@1 25%, pass@3 35% on 20 easy problems; three answers cost 3.1x one (goal 1.5 missed). RTM-15: same 10 results, only the 2.8 s of test time saved. SWP-W5, RCR-9, SWP-W1/W2: no gain. SWP-R5: 39% fewer tokens in order, wrong stops 3 instead of 1. Fuzzing with AddressSanitizer: 5.5 million inputs for the ONNX reader, 3.9 million for the whisper.cpp reader, no crash. Checks: see logs/checks.

passed 6184, failed 0, skipped 150.

## Failures and analysis

The archived logs are the last full round, on the code merged with main at fa87e122: no failure. In earlier rounds four runtime tests stopped at the engine's 16 GiB free-disk floor (disk filled by build output) and passed with free space, and cap424 missed its 2 ms limit once (2.9 ms) while other builds ran; alone it passed 20 of 20, at most 0.7 ms. End-to-end check T2-F20-04 failed only because docs linked to this run before it was archived; repeated after archiving, see the pull request. Earlier LiveCodeBench and sweep runs with a model that the server did not list were invalid and are not included.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo run --release -p nexus-runtime --example runtime_rows_lab -- shared MODEL.gguf 4096 (modes in the file header); tests/real/runtime/sweep_bench.py; scripts/lcb/nexus_lcb.py run

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/lcb/r1.jsonl`: other evidence
- `artifacts/lcb/r2.jsonl`: other evidence
- `artifacts/lcb/r3.jsonl`: other evidence
- `artifacts/lcb/s1.jsonl`: other evidence
- `artifacts/lcb/s2.jsonl`: other evidence
- `artifacts/lcb/s3.jsonl`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/checks/cap424-20-repeats.txt`: log of the run
- `logs/checks/claude-ui-tail.txt`: log of the run
- `logs/checks/exit-codes.txt`: log of the run
- `logs/checks/fuzz-onnx-tail.txt`: log of the run
- `logs/checks/fuzz-whisper-tail.txt`: log of the run
- `logs/checks/python-unit.txt`: log of the run
- `logs/checks/real-models.txt`: log of the run
- `logs/checks/rust-tests-summary.txt`: log of the run
- `logs/checks/tier1.log`: log of the run
- `logs/checks/tier2.log`: log of the run
- `logs/checks/tier3.log`: log of the run
- `logs/checks/tier4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/measure/c4.log`: result file
- `results/measure/cap.log`: result file
- `results/measure/comp.log`: result file
- `results/measure/lab.log`: result file
- `results/measure/lab2.log`: result file
- `results/measure/lcb.log`: result file
- `results/measure/sw.log`: result file
- `results/measure/sw_granite_first.log`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/sweeps/sw_g-corpus.json`: result file
- `results/sweeps/sw_g-cycles-000-until_seq_k3.json`: result file
- `results/sweeps/sw_g-cycles-001-carry_seq_k3.json`: result file
- `results/sweeps/sw_g-extras-carry_seq_k3.json`: result file
- `results/sweeps/sw_g-metrics.json`: result file
- `results/sweeps/sw_g-results.json`: result file
- `results/sweeps/sw_g-summary.md`: result file
- `results/sweeps/sw_q_planted-corpus.json`: result file
- `results/sweeps/sw_q_planted-cycles-000-until_ranked_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-001-carry_ranked_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-002-until_seq_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-003-carry_seq_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-004-until_ranked_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-005-carry_ranked_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-006-until_seq_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-007-carry_seq_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-008-until_ranked_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-009-carry_ranked_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-010-until_seq_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-011-carry_seq_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-012-until_ranked_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-013-carry_ranked_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-014-until_seq_k3.json`: result file
- `results/sweeps/sw_q_planted-cycles-015-carry_seq_k3.json`: result file
- `results/sweeps/sw_q_planted-extras-carry_ranked_k3.json`: result file
- `results/sweeps/sw_q_planted-extras-carry_seq_k3.json`: result file
- `results/sweeps/sw_q_planted-metrics.json`: result file
- `results/sweeps/sw_q_planted-results.json`: result file
- `results/sweeps/sw_q_planted-summary.md`: result file
- `results/sweeps/sw_q_twohop-corpus.json`: result file
- `results/sweeps/sw_q_twohop-cycles-000-until_ranked_k3.json`: result file
- `results/sweeps/sw_q_twohop-cycles-001-carry_ranked_k3.json`: result file
- `results/sweeps/sw_q_twohop-cycles-002-until_seq_k3.json`: result file
- `results/sweeps/sw_q_twohop-cycles-003-carry_seq_k3.json`: result file
- `results/sweeps/sw_q_twohop-cycles-004-until_ranked_k3.json`: result file
- `results/sweeps/sw_q_twohop-cycles-005-carry_ranked_k3.json`: result file
- `results/sweeps/sw_q_twohop-cycles-006-until_seq_k3.json`: result file
- `results/sweeps/sw_q_twohop-cycles-007-carry_seq_k3.json`: result file
- `results/sweeps/sw_q_twohop-extras-carry_ranked_k3.json`: result file
- `results/sweeps/sw_q_twohop-extras-carry_seq_k3.json`: result file
- `results/sweeps/sw_q_twohop-metrics.json`: result file
- `results/sweeps/sw_q_twohop-results.json`: result file
- `results/sweeps/sw_q_twohop-summary.md`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_175528Z_runtime_920c0dd`
