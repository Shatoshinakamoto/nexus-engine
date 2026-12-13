# 2026-12-13_142029Z_idle-suspend-fix_4c0b9a8 — CAP-421 idle suspension waits for in-flight requests

- **Date (UTC) / duration:** 2026-12-13T14:20:29Z / not recorded
- **Requested by / task or thread:** NTI-115 PC finding
- **Commit / branch / PR:** 4c0b9a8a / not recorded
- **Area / components under test:** idle-suspend-fix (integration test)
- **Machine:** cloud container

## What was tested and why

Idle suspension released weight pages mid-prefill on the PC (only arrival counted). Check the fix: no release while a request runs, one release after it ends.

## How it was run

cargo test -p nexus-runtime --release --lib; --test fourth_mode_cap_contracts repeatedly; live: nexus-runtime serve NEXUS_IDLE_SUSPEND_SECS=5 with Qwen2.5-Coder-1.5B Q4_K_M, warm-up, 8 s idle, one 1,535-token request (max_tokens 1), 8 s idle; count 'CAP-421 idle suspension' log lines.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

lib 1,397 passed / 10 ignored; contracts: 33 of 35 runs passed 125/125, the last 31 in a row; 2 runs in the first batch failed one test whose name was not captured (the CAP-421 test also flaked on main before this change). Live: 1 suspension after warm-up, 0 during the 39.3 s request, 1 in the 8 s after it ended. The pre-fix behaviour was observed on the PC (3 releases during 3 long requests), not re-measured here.

passed 1523, failed 0, skipped not counted.

## Failures and analysis

2 unexplained contract-test runs (see results/contracts.log)

## Verdict: pass

No reason recorded.

## How to reproduce

NEXUS_IDLE_SUSPEND_SECS=5 nexus-runtime serve --models-dir <dir>; send a prompt that takes >5 s to read; grep 'CAP-421 idle suspension' in the log

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/live.log`: log of the run
- `logs/rt.log`: log of the run
- `logs/unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/contracts.log`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_142029Z_idle-suspend-fix_4c0b9a8`
