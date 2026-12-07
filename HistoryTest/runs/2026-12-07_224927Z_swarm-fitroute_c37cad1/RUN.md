# 2026-12-07_224927Z_swarm-fitroute_c37cad1 — RTM-19 fit facts in swarm adverts + routing score; whole nexus-swarm suite

- **Date (UTC) / duration:** 2026-12-07T22:49:27Z / 21.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c37cad194de4a6e711ff4799965246a3685a7c92 / not recorded
- **Area / components under test:** swarm-fitroute (unit test)
- **Machine:** cloud container

## What was tested and why

fit_route.rs parse/check/rank and advert build_full/verify with the optional fit key; regression of every nexus-swarm test

## How it was run

cargo test -p nexus-swarm (lib + integration labs)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 119, failed 0, skipped 0 (tests); exit code 0; duration 21.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c37cad194de4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_224927Z_swarm-fitroute_c37cad1`
