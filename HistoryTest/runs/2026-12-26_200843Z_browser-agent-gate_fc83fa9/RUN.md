# 2026-12-26_200843Z_browser-agent-gate_fc83fa9 — Browser agent, the three misses of the fourth set again with the 7B (NTI-157): 3 of 3 (development run)

- **Date (UTC) / duration:** 2026-12-26T20:08:43Z / 703.0 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** fc83fa96be2c3444a97c77e27be107138e7766e5 / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Whether the fixes for a list over two pages, a page crowded out of the reading limit and an unsent form work. Development data: this set had been used.

## How it was run

Same frozen program (SHA-256 a76a47d6a154ffbd9e2ea7026af195e6db66653966d4c13d8e0247fb2b29d968), NEXUS_BROWSER_AGENT_ONLY=tool-count,late-cost,reminders.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

3 of 3 passed, 13 model calls.

passed 3, failed 0, skipped not counted; duration 703.0 s.

## Failures and analysis

none

## Verdict: pass

No reason recorded.

## How to reproduce

As gate_held_out_four_ten_tasks_with_a_local_model with NEXUS_BROWSER_AGENT_ONLY=tool-count,late-cost,reminders

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/dev4.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/dev4.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_200843Z_browser-agent-gate_fc83fa9`
