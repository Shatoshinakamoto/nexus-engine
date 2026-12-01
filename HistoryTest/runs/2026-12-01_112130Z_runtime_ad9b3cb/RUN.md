# 2026-12-01_112130Z_runtime_ad9b3cb — Full nexus-runtime lib/bin tests and adapter, desktop-route, swarm, network training integration tests with NT-08

- **Date (UTC) / duration:** 2026-12-01T11:21:30Z / 99.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ad9b3cb7 / claude/project-thread-ys5ujq
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

All nexus-runtime lib and bin unit tests plus integration tests touching adapters, desktop routes, generations, the swarm node and network training

## How it was run

cargo test --release -p nexus-runtime --lib --bins --test desktop_routes --test cube_adapters --test runtime_integration --test adapter_generations_http --test network_training_lab, then cargo test --release -p nexus-swarm

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 986, failed 0, skipped 6 (tests); exit code 0; duration 99.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ad9b3cb7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_112130Z_runtime_ad9b3cb`
