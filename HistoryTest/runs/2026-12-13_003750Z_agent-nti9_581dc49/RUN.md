# 2026-12-13_003750Z_agent-nti9_581dc49 — NTI-9 agent study: tool pruning, 3-confirmation micro-skill, failure-loop redirect; Qwen2.5-Coder-1.5B native, LCB v6 ea

- **Date (UTC) / duration:** 2026-12-13T00:37:50Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 581dc4943bb2e3d3fa3ecb087599939c69ebf1fe / not recorded (test harness at 581dc494)
- **Area / components under test:** agent-nti9 (eval test)
- **Machine:** cloud container

## What was tested and why

Row NTI-9 gate: >=10% fewer tokens with no pass-rate loss. Learned items from the design half (12 even problems), applied frozen to the held-out half (12 odd problems).

## How it was run

python3 scripts/research/nti9_agent_study.py --problems easy40.jsonl (v6 easy, seed 1) --release test6.jsonl --count 24 --model qwen2.5-coder-1.5b-instruct-q4_k_m on nexus-runtime serve, native tool calls, temperature 0, max 4 turns, 1200 max tokens per turn. Graded on all tests in the unshare -rn sandbox.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

base 12 tools: design 1/12 15,683 tokens, held-out 0/12 15,592. prune (kept run_public_tests + submit; 10 tools never called): design 0/12 8,706, held-out 0/12 8,518 = 45.4% fewer tokens. Micro-skill: 0 confirmations, not promoted (skill arm = prune configuration). Redirect: 0 firings. The model never called a tool in any arm: every answer was plain text with a code block.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Floor effect: on these 24 problems the same model solves 2 design / 0-1 held-out even without tools (NTI-7 run), so 'no pass loss' cannot be measured (0 vs 0 is not evidence). The micro-skill and redirect need tool calls and were never exercised. Re-run with a 7B model on the PC (NTI-PC-9); a 7B load in the cloud box was killed for lack of memory.

## Verdict: partial

No reason recorded.

## How to reproduce

bash: see How; script committed with this run's follow-up commit

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/log.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/base-design.jsonl`: result file
- `results/base-heldout.jsonl`: result file
- `results/learned.json`: result file
- `results/prune-design.jsonl`: result file
- `results/prune-heldout.jsonl`: result file
- `results/redirect-design.jsonl`: result file
- `results/redirect-heldout.jsonl`: result file
- `results/summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_003750Z_agent-nti9_581dc49`
