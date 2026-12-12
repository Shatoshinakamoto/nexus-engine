# 2026-12-12_132734Z_fourth-mode-caps_a07b630 — wasmi 2.0.6 on Windows: the debug crash is gone

- **Date (UTC) / duration:** 2026-12-12T13:27:34Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** a07b63042 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

MCP-NX suites and the runtime contract suite that crashed or were at risk with the older wasmi.

## How it was run

Debug, one thread for the proxy suites, then the two wasmi-heavy suites again with wasmi forced to opt-level 3. cap292 and cap320 filtered out because they need npm packages and installs are not allowed on this PC.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Default: caps 33, deep_grid 121 (5 ignored), more_caps 12. Runtime fourth_mode_cap_contracts 119. With wasmi opt-level 3: deep_grid 121 (5 ignored), more_caps 12.

passed 285, failed 0, skipped 7.

## Failures and analysis

None recorded.

## Verdict: pass

No crash and no failure in any selected test.

## How to reproduce

Check out commit `a07b63042` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/default.log`: log of the run
- `logs/opt3.log`: log of the run
- `logs/run-wasmi.txt`: log of the run
- `logs/runtime-caps.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_132734Z_fourth-mode-caps_a07b630`
