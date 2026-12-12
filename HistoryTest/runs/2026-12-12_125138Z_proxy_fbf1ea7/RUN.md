# 2026-12-12_125138Z_proxy_fbf1ea7 — Runtime integration rerun and MCP-NX debug crash isolation

- **Date (UTC) / duration:** 2026-12-12T12:51:38Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** fbf1ea78e / not recorded
- **Area / components under test:** proxy (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Rerun of three test files that failed at 565e6d28, and which build setting triggers the remaining crash.

## How it was run

mcp_nx_more_caps with wasmi dev opt-level 3, 2, 1, 0, debug assertions off, and --release; cap292 and cap320 skipped (no npm install allowed).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

runtime_integration 59 passed, 0 failed, 3 ignored. more_caps: opt 3 and 2 access violation, opt 1 11 of 12, opt 0 stack overflow, debug assertions off still access violation, release 12 of 12. Counts here are runtime_integration plus the two crashed files as one failure each.

passed 59, failed 2, skipped 3.

## Failures and analysis

more_caps and deep_grid abort with 0xC0000005 in the committed debug configuration although portable-dispatch is the active feature. Root cause inside wasmi or the compiler not found.

## Verdict: partial

One file fixed, two still crash as committed.

## How to reproduce

Check out commit `fbf1ea78e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs-g/mcp-nx-deep.log`: log of the run
- `logs/logs-g/mcp-nx-more-noassert.log`: log of the run
- `logs/logs-g/mcp-nx-more-opt0.log`: log of the run
- `logs/logs-g/mcp-nx-more-opt1.log`: log of the run
- `logs/logs-g/mcp-nx-more-opt2.log`: log of the run
- `logs/logs-g/mcp-nx-more-release.log`: log of the run
- `logs/logs-g/mcp-nx-more.log`: log of the run
- `logs/logs-g/rt-integration.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_125138Z_proxy_fbf1ea7`
