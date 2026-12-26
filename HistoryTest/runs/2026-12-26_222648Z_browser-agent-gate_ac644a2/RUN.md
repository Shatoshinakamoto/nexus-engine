# 2026-12-26_222648Z_browser-agent-gate_ac644a2 — Browser agent: the 'latest notice' task with the 7B after the date order (NTI-158): pass (development run)

- **Date (UTC) / duration:** 2026-12-26T22:26:48Z / 380.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** ac644a268f538644961008ed0dcda2d4a4ef2ce7 / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Whether the model picks the newest item when the program puts the dates in order.

## How it was run

Frozen test program of this commit, NEXUS_BROWSER_AGENT_ONLY=latest-notice, Qwen2.5-7B-Instruct Q4_K_M.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1 of 1. The model's own answer was wrong again; the last question with the ordered dates corrected it.

passed 1, failed 0, skipped not counted; duration 380.0 s.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

gate_held_out_five_ten_tasks_with_a_local_model with NEXUS_BROWSER_AGENT_ONLY=latest-notice

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/dev5.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_222648Z_browser-agent-gate_ac644a2`
