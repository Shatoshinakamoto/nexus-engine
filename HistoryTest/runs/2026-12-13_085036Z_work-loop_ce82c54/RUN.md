# 2026-12-13_085036Z_work-loop_ce82c54 — ACC-1 work loop --candidates: unit tests + scripted e2e

- **Date (UTC) / duration:** 2026-12-13T08:50:36Z / not recorded
- **Requested by / task or thread:** Retest dropped features for accuracy gains
- **Commit / branch / PR:** ce82c547a71c8815c194815f95b3a6c844450ad7 / not recorded
- **Area / components under test:** work-loop (e2e test)
- **Machine:** cloud container

## What was tested and why

New opt-in best-of-N candidates in nexus-develop work (ACC-1): keep the first sampled answer that passes the approved check, roll back the rest; off by default; bounded to 8.

## How it was run

cargo test -p claude-rust-core --lib work_loop (7 tests incl. candidates_keep_the_first_passing_answer_and_roll_back_failures); python3 -I scripts/work_loop_e2e.py claude-rust/target/debug/nexus-develop (scripted model on 127.0.0.1, 16 checks incl. 4 new ACC-1 checks).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

unit 7/7 pass; e2e 16/16 pass (off by default fails in one round; --candidates 3 passes in round 1 with 2 candidate calls, 1 win, sampled at 0.7 with distinct seeds; --candidates 9 refused with exit 2; existing CWF-10/DEV-10/AR-15 checks unchanged).

passed 23, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Commands in How.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/wl-unit.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/wl-e2e-result.json`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_085036Z_work-loop_ce82c54`
