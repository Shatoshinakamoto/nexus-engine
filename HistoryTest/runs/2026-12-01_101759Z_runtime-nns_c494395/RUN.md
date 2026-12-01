# 2026-12-01_101759Z_runtime-nns_c494395 — NNS-5 predicted-neuron modes: runtime lib, NNS, integration and claude-ui tests

- **Date (UTC) / duration:** 2026-12-01T10:17:59Z / not recorded
- **Requested by / task or thread:** NNS-5 predictor
- **Commit / branch / PR:** c4943953e159379e8aa30e096e41e7856bf3eb67 (plus uncommitted changes) / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns (integration test)
- **Machine:** cloud container

## What was tested and why

New pred/lpred gate modes and neuro_predictor module; regression of the runtime library, all NNS test files, server integration, and the claude-ui suite (Speed tab offers pred).

## How it was run

cargo test --release -p nexus-runtime --lib --test nns_gate --test nns_server --test nns_moe --test nns_nxn --test nns_recover --test runtime_integration; cd claude-ui && npm test && npx tsc --noEmit -p .

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

lib 810 passed (3 ignored), nns_gate 7, nns_moe 4, nns_nxn 3, nns_recover 4, nns_server 2, runtime_integration 60 (3 ignored); claude-ui 209 passed, 1 skipped; tsc clean.

passed 1099, failed 0, skipped 7.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `c4943953e159` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nns5-test.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_101759Z_runtime-nns_c494395`
