# 2026-12-12_125137Z_proxy_4173e44 — MCP-NX deep grid with wasmi at dev opt-level 1

- **Date (UTC) / duration:** 2026-12-12T12:51:37Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 4173e448a / not recorded
- **Area / components under test:** proxy (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether lowering the dev optimisation of the wasmi crates stops the Windows debug access violation.

## How it was run

cargo --config profile.dev.package.{wasmi,wasmi_core,wasmi_ir,wasmi_collections}.opt-level=1; no file changed. Then the WASI GPU cell t4 alone on the RX 7900 XT.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

CPU: 121 passed, 0 failed, 5 ignored. GPU cell t4: 1 passed, no display events.

passed 122, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Every test passed with the changed build setting. This is not the committed configuration.

## How to reproduce

Check out commit `4173e448a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/deep-grid-opt1-cpu.log`: log of the run
- `logs/driver3.txt`: log of the run
- `logs/proxy-t4-opt1.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_125137Z_proxy_4173e44`
