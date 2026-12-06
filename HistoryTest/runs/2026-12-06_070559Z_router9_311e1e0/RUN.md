# 2026-12-06_070559Z_router9_311e1e0 — nexus-router9 unit + clippy, nexus-proxy, claude-rust-core parity, claude-ui tests

- **Date (UTC) / duration:** 2026-12-06T07:05:59Z / not recorded
- **Requested by / task or thread:** port-9router-routing
- **Commit / branch / PR:** 311e1e0a3b76d2e1bb763c9e80ae38788a4a1dd5 / not recorded
- **Area / components under test:** router9 (unit test)
- **Machine:** cloud container

## What was tested and why

Unit tests of the new crate, the proxy with the /r9 nest, the bridge allow-list parity (r9 actions) and the desktop UI including the new 9router tab.

## How it was run

cargo test -q -p nexus-router9; cargo clippy -p nexus-router9 --all-targets -D warnings; cargo test -q -p nexus-proxy; cargo test -q in claude-rust/core; tsc --noEmit and npm test in claude-ui.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-router9 20/20; clippy clean; nexus-proxy 79/79; claude-rust-core 207+13; claude-ui 292 pass, 1 skipped (existing skip); tsc clean.

passed 611, failed 0, skipped 1.

## Failures and analysis

None recorded.

## Verdict: pass

All suites pass.

## How to reproduce

Same commands from the repository root at this commit.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/tools/cc_run.sh`: other evidence
- `artifacts/tools/dump_reg.mjs`: other evidence
- `artifacts/tools/hermes_run.sh`: other evidence
- `artifacts/tools/nexus-router9-test-config.json`: other evidence
- `artifacts/tools/rr_run.sh`: other evidence
- `artifacts/tools/tap.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/r9tests/clippy.log`: log of the run
- `logs/r9tests/core.log`: log of the run
- `logs/r9tests/proxy.log`: log of the run
- `logs/r9tests/router9.log`: log of the run
- `logs/r9tests/tsc.log`: log of the run
- `logs/r9tests/ui.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_070559Z_router9_311e1e0`
