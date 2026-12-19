# 2026-12-19_173702Z_nxdb58-9-board_fa16ac9 — NXDB-58.9 blackboard retest on LiveCodeBench set80 (accuracy rule)

- **Date (UTC) / duration:** 2026-12-19T17:37:02Z / 0.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** fa16ac91d071706bf802faeb981ac3ee6b55a2ed (plus uncommitted changes) / not recorded (test harness at fa16ac91d)
- **Area / components under test:** nxdb58-9-board (eval test)
- **Machine:** cloud container

## What was tested and why

Retest of EMB-9 / NXDB-58.9 (blackboard of specialists) under the owner's 2026-12-13 accuracy rule: does a board of three role prompts (edge cases, algorithms, tester), each one greedy call, picked by the problem's PUBLIC tests, beat compute-matched best-of-N sampling (ACC-1, shipped) on pass@1?

## How it was run

LCB v6 easy 40 seed 1 + v5 easy 40 seed 2 (same set80 as run 2026-12-13_085028Z_lcb-accuracy_ce82c54, rebuilt and checked id for id). Qwen2.5-Coder-1.5B-Instruct Q4_K_M (Apache-2.0), native nexus-runtime serve (Dec 12 build, NEXUS_MATVEC_POOL=rayon), greedy max 1000 tokens, role text via nexus_lcb.py gen --extra-instruction, only on the 64 problems whose greedy answer fails its public tests (as the archived adaptive best-of-4). Selection with accuracy_modes.py bestof (public tests only); grading on all tests with nexus_lcb.py eval (unshare -rn sandbox). Greedy and T=0.8 samples reused from the archived run; paired McNemar + bootstrap CI in summary.py.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

pass@1 of 80: greedy 11; best-of-4 sampling 34; board3 27 (-8.75 pts, CI [-18.75, 0], McNemar p 0.12, 4 gained 11 lost, 2.25x tokens: 63,886 vs 28,432); board2 18 vs best-of-3 31 (-16.25, CI [-26.25, -7.5], p 0.002); greedy+tester 24 vs greedy+1 sample 17 (+8.75, CI [0, 18.75], p 0.12, 3.4x tokens); best-of-4 with a tester candidate in place of one sample 33 vs 34 (p 1). Specialists alone on the 64 greedy failures: edge 4, algo 3, tester 13.

passed 1, failed 0, skipped not counted; exit code 0; duration 0.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `fa16ac91d071` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/run.sh`: other evidence
- `artifacts/summary.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results/b2-eval.jsonl`: result file
- `results/results/b2-stats.json`: result file
- `results/results/best3-eval.jsonl`: result file
- `results/results/best3-score.json`: result file
- `results/results/best3-stats.json`: result file
- `results/results/board2-eval.jsonl`: result file
- `results/results/board2-score.json`: result file
- `results/results/board2-stats.json`: result file
- `results/results/board3-eval.jsonl`: result file
- `results/results/board3-score.json`: result file
- `results/results/board3-stats.json`: result file
- `results/results/gt-eval.jsonl`: result file
- `results/results/gt-stats.json`: result file
- `results/results/mix-eval.jsonl`: result file
- `results/results/mix-stats.json`: result file
- `results/results/sp-algo-eval.jsonl`: result file
- `results/results/sp-algo.jsonl`: result file
- `results/results/sp-edge-eval.jsonl`: result file
- `results/results/sp-edge.jsonl`: result file
- `results/results/sp-tester-eval.jsonl`: result file
- `results/results/sp-tester.jsonl`: result file
- `results/results/summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_173702Z_nxdb58-9-board_fa16ac9`
