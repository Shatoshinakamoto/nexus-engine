# 2026-12-26_183424Z_claude-desktop_61e999a — An agent asks for a browser run through the real programs; desktop core, window and runtime profile suites (NTI-110, NTI

- **Date (UTC) / duration:** 2026-12-26T18:34:24Z / not recorded
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 61e999a04720d0f48b44d3045ce97eec1c234750 / not recorded
- **Area / components under test:** claude-desktop (integration test)
- **Machine:** cloud container

## What was tested and why

Does a browser run that an agent asks for start only after the person's Start, with one approved and one refused form and exactly one POST? Do the desktop core, the window, the TypeScript parity tests and the P2P runtime profile (with /api/show) still pass after merging main?

## How it was run

Real nexus-proxy started with the app's own launch plan, real nexus-browse, headless Chromium, scripted model, scripted dialogs, a loopback site, no window. Then the whole claude-rust-core and claude-ui suites, npm test of claude-rust, and the runtime's p2p_profile and ollama_direct_compat tests.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

The asked run: no page request before Start, first form allowed, second refused, one POST, the agent read the answer, a second Start of the same request was refused. Whole suites: see the logs, 0 failed. A click-through in a window on Linux or macOS was not done.

passed 1686, failed 0, skipped not counted.

## Failures and analysis

None in the recorded runs. A first try pointed at a wrong file instead of Chromium and stopped with that message.

## Verdict: pass

No reason recorded.

## How to reproduce

claude-rust/core/src/bridge.rs: browse_real tests (their doc comment names the environment); cargo test -p claude-rust-core in claude-rust; npm test and npm run typecheck in claude-ui; cargo test -p nexus-runtime --test p2p_profile --test ollama_direct_compat

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/deskrun/cr_all2.log`: log of the run
- `logs/deskrun/crjs.log`: log of the run
- `logs/deskrun/nti110_real2.log`: log of the run
- `logs/deskrun/nti78_real2.log`: log of the run
- `logs/deskrun/rt2.log`: log of the run
- `logs/deskrun/ui_all2.log`: log of the run
- `logs/deskrun/ui_tc.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/nti110_real2.json`: result file
- `results/nti78_real2.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_183424Z_claude-desktop_61e999a`
