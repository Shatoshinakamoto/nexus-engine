# 2026-12-07_122000Z_nexus-cli-agent_2de97f9 — CLI-2 development runs with Qwen2.5-Coder 1.5B (before the final code)

- **Date (UTC) / duration:** 2026-12-07T12:20:00Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI (CLI-2)
- **Commit / branch / PR:** 2de97f9a98faaf78d25765c376d30d968b1a9a35 / not recorded
- **Area / components under test:** nexus-cli-agent (e2e test)
- **Machine:** cloud container

## What was tested and why

Development iterations of the nexus agent against a 1.5B coder model; each run led to a change (real chat turns, READ shown as FILE block, EDIT leniency, check file protection, unchanged-write hint, TODO plan-only).

## How it was run

Same sample repo as the 7B run; working-tree builds BEFORE commit 2de97f9a98faaf78d25765c376d30d968b1a9a35 (so the code differs run to run; kept as development evidence, not as a result of 2de97f9a98faaf78d25765c376d30d968b1a9a35).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 7, skipped not counted.

## Failures and analysis

No run fixed the bug. Runs 2-4: model echoed the flattened transcript and noted TODOs instead of acting. Runs 5-8: format learned (writes files, runs tests, check refuses early DONE) but the model rewrote the test or wrote stats.py unchanged. Conclusion: 1.5B is below what this task needs; the 7B passes (separate run).

## Verdict: fail

No reason recorded.

## How to reproduce

as the 7B run with --model qwen2.5-coder-1.5b-instruct-q8_0

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run2.log`: log of the run
- `logs/run3.log`: log of the run
- `logs/run4.log`: log of the run
- `logs/run5.log`: log of the run
- `logs/run6.log`: log of the run
- `logs/run7.log`: log of the run
- `logs/run8.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_122000Z_nexus-cli-agent_2de97f9`
