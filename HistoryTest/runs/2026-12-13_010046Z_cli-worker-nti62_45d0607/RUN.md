# 2026-12-13_010046Z_cli-worker-nti62_45d0607 — NTI-62: Aider 0.86.2 as a coordinator worker on 10 LCB v6 easy problems, Qwen2.5-Coder-1.5B native, default vs --no-auto

- **Date (UTC) / duration:** 2026-12-13T01:00:46Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 45d0607f93690f30e28ff7269cb4aa1380c087f8 / not recorded (test harness at 45d0607f)
- **Area / components under test:** cli-worker-nti62 (eval test)
- **Machine:** cloud container

## What was tested and why

One measured run of an external coding CLI as a NEXUS coordinator worker (row NTI-62): the coordinator hands a task folder, the worker edits solution.py, the coordinator grades on all tests; tokens counted by a loopback relay.

## How it was run

python3 scripts/research/nti62_cli_workers.py --problems easy40.jsonl --count 10 --model qwen2.5-coder-1.5b-instruct-q4_k_m --agent "$(cat agent.txt)" (second arm adds --no-auto-lint). Aider with --no-git, analytics off, no update check, no shell suggestions, no URL detection, whole edit format, repo map off; model-settings max_tokens 2000 temperature 0. Direct single-call baseline = NTI-7 normal arm on the same 10 problems.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

aider default: 1/10, 49,531 tokens, 30 requests, 899 s. aider --no-auto-lint: 1/10, 11,185 tokens, 10 requests, 216 s. Direct call (NTI-7 normal arm, same 10): 1/10, 5,055 tokens. Same problem solved everywhere (3747). Aider's auto-lint flags 'List' (F821; LeetCode code relies on the grader's typing import) and spends up to 3 reflections per problem: 4.4x the tokens, no extra pass. Each worker wrote only solution.py plus its own .aider.chat.history.md.

passed 1, failed 9, skipped not counted.

## Failures and analysis

Without model settings, Aider sent no max_tokens and the runtime's 32-token default cut every reply (row NTI-100). Low pass counts are the 1.5B floor, not the worker shape.

## Verdict: pass

No reason recorded.

## How to reproduce

See How.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/log.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/agent.txt`: test project as it was given to the test
- `projects/input/model-metadata.json`: test project as it was given to the test
- `projects/input/model-settings.yml`: test project as it was given to the test
- `results/res/aider-nolint-results.jsonl`: result file
- `results/res/aider-nolint-summary.json`: result file
- `results/res/aider-results.jsonl`: result file
- `results/res/aider-summary.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_010046Z_cli-worker-nti62_45d0607`
