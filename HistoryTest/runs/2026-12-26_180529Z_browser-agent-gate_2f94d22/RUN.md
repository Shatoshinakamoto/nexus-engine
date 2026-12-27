# 2026-12-26_180529Z_browser-agent-gate_2f94d22 — Development runs of the browser agent on two spent task sets with the 7B (NTI-134, NTI-156)

- **Date (UTC) / duration:** 2026-12-26T18:05:29Z / not recorded
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 2f94d2209a38ddc77527a8440198952914b055ae / not recorded
- **Area / components under test:** browser-agent-gate (eval test)
- **Machine:** cloud container

## What was tested and why

Practice runs on task sets that had been used before, to find causes of misses. They are development data, not a gate; each log comes from an earlier program than the frozen one.

## How it was run

Sets 2 and 3 of nti10_browser_agent.rs with Qwen2.5-7B-Instruct Q4_K_M on nexus-runtime over loopback, 4 CPU cores. dev3b: set 3 with an early scout; dev2c: set 2; chk: the four misses with page notes (11deac476); chkB: the same four with the list first (9b933d014); chkC: two of them again with the reason first.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Set 3: 9 of 10. Set 2: 7 of 10. The four misses again: 2 of 4 (chk), 2 of 4 (chkB, now the first counting task passes), 1 of 2 (chkC, press-latest passes). book-count never passed in a whole run; its cause (the last question showed refused steps) was fixed in 2f94d2209 and checked on the exact captured prompt only. Together 21 of 30 task runs.

passed 21, failed 9, skipped not counted.

## Failures and analysis

See the logs: wrong counts of lists over two pages, going round between two pages, picking the older of two news items.

## Verdict: partial

No reason recorded.

## How to reproduce

gate_held_out_two_ten_tasks_with_a_local_model and gate_held_out_three_ten_tasks_with_a_local_model with NEXUS_BROWSER_AGENT_ONLY

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/dev/chk2.log`: log of the run
- `logs/dev/chk3.log`: log of the run
- `logs/dev/chkB2.log`: log of the run
- `logs/dev/chkB3.log`: log of the run
- `logs/dev/chkC2.log`: log of the run
- `logs/dev/chkC3.log`: log of the run
- `logs/dev/dev2c.log`: log of the run
- `logs/dev/dev3b.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_180529Z_browser-agent-gate_2f94d22`
