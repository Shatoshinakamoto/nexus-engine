# 2026-12-27_003156Z_agent-resume-gate_f2afc5f — NTI-144 gate, resume wording only: stopped after 4 of 12 sessions, 0 right

- **Date (UTC) / duration:** 2026-12-27T00:31:56Z / not recorded
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** f2afc5f6a / not recorded
- **Area / components under test:** agent-resume-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Whether a coding agent continues at the right place after its steps were compacted, with the first turn exactly as the program built it at this commit (summary, recovery record, resume wording).

## How it was run

Scripted sessions, seed 83; Qwen2.5-7B-Instruct Q4_K_M on nexus-runtime (loopback, 4 cores); one compaction call and one next-step call per session.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

0 of 4 sessions right. Every answer reads pkg/core.py or another finished file again.

passed 0, failed 4, skipped not counted.

## Failures and analysis

All four. The record lists finished work but does not say what is left, so the model starts over. Stopped by hand after 4 sessions: the goal of 8 of 12 had become very unlikely and the machine was needed for the fix.

## Verdict: fail

No reason recorded.

## How to reproduce

python3 -I scripts/research/nti83_recovery_packet.py --endpoint http://127.0.0.1:11436 --model qwen2.5-7b-instruct-q4_k_m --sessions 12 --arms S --first-turns first.json --no-recall --out q7.jsonl --report q7.json (at commit f2afc5f6a)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/q7.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/q7.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-27_003156Z_agent-resume-gate_f2afc5f`
