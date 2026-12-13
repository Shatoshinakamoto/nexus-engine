# 2026-12-13_115742Z_runtime-nxmfacts_81ae622 — PRC-39b .nxm fit facts from the embedded manifest (tests)

- **Date (UTC) / duration:** 2026-12-13T11:57:42Z / 1.0 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 81ae622d3b14684d0c3fc772e445a1251aaab424 / not recorded
- **Area / components under test:** runtime-nxmfacts (integration test)
- **Machine:** cloud container

## What was tested and why

.nxm without a card: facts equal the .nexus facts, basis nxm-manifest; card, route and RTM-2 suites unchanged

## How it was run

cargo test -p nexus-runtime --test rtm4_nxm_model_card --test rtm2_fit_facts_formats --test fit_route_http

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 1.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `81ae622d3b14` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_115742Z_runtime-nxmfacts_81ae622`
