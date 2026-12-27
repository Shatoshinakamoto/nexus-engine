# 2026-12-26_233454Z_browser-agent-gate_ac644a2 — Route memory gate (NTI-133) with the 7B: 10 of 10 twice, 17% fewer model calls, gate of 30% not met

- **Date (UTC) / duration:** 2026-12-26T23:34:54Z / not recorded
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** ac644a268f538644961008ed0dcda2d4a4ef2ce7 / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Whether a second run of the same ten used tasks with one route memory needs at least 30% fewer model calls and passes no fewer tasks.

## How it was run

gate_route_memory_repeat_ten_tasks_with_a_local_model, frozen test program (bab3660c1d592517ce62c1837ee222fcdc9e784a910c1a5e12552681b9f32d96), Qwen2.5-7B-Instruct Q4_K_M on nexus-runtime over loopback, 4 CPU cores.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

First pass 10 of 10, 54 model calls. Second pass 10 of 10, 45 model calls, 10 steps replayed: 16.7% fewer. The task set was used before (6 of 10 on 2026-12-13, 8 of 10 earlier today), so 10 of 10 is development data.

passed 20, failed 0, skipped not counted.

## Failures and analysis

The gate of 30% is missed. cheapest-page2 and lamp-count go round between pages until the step budget ends, cost 13 calls each in both passes and teach no route. Without these two the calls went from 28 to 19 (32% fewer).

## Verdict: fail

No reason recorded.

## How to reproduce

cargo test -p nexus-proxy --test nti10_browser_agent gate_route_memory_repeat -- --ignored --nocapture with NEXUS_BROWSER_AGENT_ENDPOINT, _MODEL and _MEMORY_REPORT

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/mem.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/mem.json`: result file
- `results/mem.json.pass1.json`: result file
- `results/mem.json.pass2.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 3 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_233454Z_browser-agent-gate_ac644a2`
