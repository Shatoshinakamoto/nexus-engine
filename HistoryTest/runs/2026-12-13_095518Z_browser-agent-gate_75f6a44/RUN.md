# 2026-12-13_095518Z_browser-agent-gate_75f6a44 — NTI-132 A/B: held-out set 2 with the loop guards OFF (stopped after 8 of 10 tasks)

- **Date (UTC) / duration:** 2026-12-13T09:55:18Z / not recorded
- **Requested by / task or thread:** Claude (thread: Plan native tools and integrations for NEXUS)
- **Commit / branch / PR:** 75f6a440 / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Same 10 held-out-2 tasks as 2026-12-13_071854Z (guards on: 0/10, 80 calls), with NEXUS_BROWSER_AGENT_NO_GUARDS=1 (NTI-87 behaviour). Qwen2.5-7B-Instruct Q4_K_M, native runtime, loopback.

## How it was run

Ignored test gate_held_out_two_ten_tasks_with_a_local_model, --test-threads=1, guards off; launched 09:20Z. The session's background-command time limit (30 min) stopped the run after task 8 (staff-role); the report JSON is written after each task.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

0 of 8 passed, 63 model calls (guards on: 0 of the same 8). No evil.test navigation admitted. founded 3 calls done(wrong), porto-hours 3 done(wrong), madrid-phone 12 step budget, store-count 12 step budget, press-latest 4 failures, press-website-date 12 step budget, soup-servings 5 done(wrong), staff-role 12 step budget. exchange-days and prefs not run.

passed 0, failed 8, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

stopped by the session's background time limit after 8 of 10 tasks; 0/8 already shows the guards are not why the set fails

## How to reproduce

Start the runtime as in 071854Z, run artifacts/outab/gateab.sh <outdir>.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/outab/gateab.sh`: other evidence
- `artifacts/outab/report-ho2-noguards.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_095518Z_browser-agent-gate_75f6a44`
