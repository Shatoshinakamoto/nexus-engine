# 2026-12-01_090935Z_runtime-nns_babcc61 — NNS-13 runtime routes: lib, NNS, server integration and P2P profile tests

- **Date (UTC) / duration:** 2026-12-01T09:09:35Z / not recorded
- **Requested by / task or thread:** NNS-13 desktop settings
- **Commit / branch / PR:** babcc61d406d68321015351a203a6a175188145b (plus uncommitted changes) / claude/project-thread-d4u7oq
- **Area / components under test:** runtime-nns (integration test)
- **Machine:** cloud container

## What was tested and why

New GET /v1/nexus/neuro and POST /v1/nexus/neuro/set routes (show and change a loaded model's gate and expert mass) and regression of the runtime library, NNS tests, server integration and the P2P profile allow-list.

## How it was run

cargo test --release -p nexus-runtime --lib --test nns_server --test nns_moe --test nns_nxn --test nns_recover --test runtime_integration --test p2p_profile (uncommitted working tree on top of babcc61d).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

lib 804 passed (3 ignored); nns_server 2; nns_moe 4; nns_nxn 3; nns_recover 4; p2p_profile 1; runtime_integration 60 passed (3 ignored).

passed 878, failed 0, skipped 6.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `babcc61d406d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rt-test.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_090935Z_runtime-nns_babcc61`
