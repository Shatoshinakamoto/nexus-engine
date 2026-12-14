# 2026-12-13_085028Z_lcb-accuracy_ce82c54 — ACC-1..4: accuracy retest of dropped answer modes on LiveCodeBench (80 easy, Qwen2.5-Coder 1.5B/0.5B, native runtime)

- **Date (UTC) / duration:** 2026-12-13T08:50:28Z / not recorded
- **Requested by / task or thread:** Retest dropped features for accuracy gains
- **Commit / branch / PR:** ce82c547a71c8815c194815f95b3a6c844450ad7 / not recorded (test harness at 269169da80dbb1a5ce3b4dbf9059e6ef6b1933cc)
- **Area / components under test:** lcb-accuracy (eval test)
- **Machine:** cloud container

## What was tested and why

Owner rule 2026-12-13: features that raise accuracy count even when slower (speed/accuracy/usage triangle). Retest of ideas dropped or never built for cost: best-of-N with public-test selection (arena EXP-A5), repair rounds from the failing public test (arena T1-T3), small->big escalation (arena L9/NX-22), answer-only line (NTI-7/NTI-111, pooled from archived runs).

## How it was run

Problems: LCB v6 easy 40 seed 1 (test6 sha bb4c364f...) + v5 easy 40 seed 2 (test5 sha 7f77571c...), selected with n_public. Native nexus-runtime serve (runtime built at 258ce6f0), Qwen2.5-Coder-1.5B-Instruct Q4_K_M (sha cc324af0...) and 0.5B (sha 1d961463...), Apache-2.0. Greedy T=0 max 1000; extra samples T=0.8 seed 100 n=3 only where greedy fails public tests (adaptive), control arm n=3 on the other 16; repair 2 rounds T=0; escalation on public-test failure. Modes see public tests only; final grading on all tests in the unshare -rn sandbox. Driver scripts run.sh/run3.sh in artifacts.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

pass@1 (80 problems): greedy 1.5B 13.75% (11), 1,344 s, 7,485 tokens, 80 calls. Best-of-4 adaptive 42.5% (34), +28.75 pts CI [18.75, 38.75], 3,690 s (2.75x), 28,432 tokens (3.8x), 272 calls. Plain T=0.8 single sample 21.25% (+7.5 vs greedy, CI [0.83, 14.17]); best-of-4 vs plain sampling +21.25 CI [14.58, 27.92] (selection itself helps). Repair 2 rounds 15.0% (12), +1.25 CI [0, 3.75], 4,241 s (3.2x), 26,666 tokens. 0.5B greedy 1.25%; escalate 0.5B->1.5B 13.75% (76/80 escalated), 1,716 s vs 1,344 s for 1.5B alone: no gain. Answer-only line pooled (NTI-7 + NTI-111 runs): 13.75% -> 17.5%, +3.75 CI [-2.5, 10], 5 gained 2 lost, fewer tokens.

passed 1, failed 0, skipped not counted.

## Failures and analysis

The first extra-sample pass errored (URLError) after the runtime was OOM-killed when a 7B model loaded beside the 1.5B and 0.5B (gguf-direct transcodes 7B to 7.7 GiB); errored rows were removed and regenerated with only the 1.5B loaded. 1.5B->7B escalation not finished: the 7B needs ~230 s per problem on 4 vCPU (moved to the PC list). The runtime did not stop on SIGTERM while computing an abandoned 7B stream (SIGKILL needed).

## Verdict: pass

Best-of-N with public-test selection is a large, significant accuracy gain at a known speed/usage cost: built opt-in (ACC-1). Repair is already on in the work loop; escalation 0.5->1.5 shows no gain; answer-only line stays a harness option.

## How to reproduce

See docs/commands/nexus-lcb.md 'Accuracy modes' and artifacts run.sh/run3.sh; selection commands in How.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/run.sh`: other evidence
- `artifacts/run3.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/res/b15-eval.jsonl`: result file
- `results/res/b15-score.json`: result file
- `results/res/b15-stats.json`: result file
- `results/res/b15.jsonl`: result file
- `results/res/compare-g15-vs-b15.json`: result file
- `results/res/compare-g15-vs-esc.json`: result file
- `results/res/compare-g15-vs-g05.json`: result file
- `results/res/compare-g15-vs-r15.json`: result file
- `results/res/compare-g15-vs-samp.json`: result file
- `results/res/compare-nti111-pooled.json`: result file
- `results/res/compare-samp-vs-b15.json`: result file
- `results/res/esc-eval.jsonl`: result file
- `results/res/esc-score.json`: result file
- `results/res/esc-stats.json`: result file
- `results/res/esc.jsonl`: result file
- `results/res/g05-eval.jsonl`: result file
- `results/res/g05-score.json`: result file
- `results/res/g05.jsonl`: result file
- `results/res/g15-eval.jsonl`: result file
- `results/res/g15-score.json`: result file
- `results/res/g15.jsonl`: result file
- `results/res/r15-eval.jsonl`: result file
- `results/res/r15-score.json`: result file
- `results/res/r15-stats.json`: result file
- `results/res/r15.jsonl`: result file
- `results/res/s15-eval.jsonl`: result file
- `results/res/s15.jsonl`: result file
- `results/res/s15p-eval.jsonl`: result file
- `results/res/s15p.jsonl`: result file
- `results/res/samp-eval.jsonl`: result file
- `results/res/samp-score.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_085028Z_lcb-accuracy_ce82c54`
