# 2026-12-12_130900Z_runtime-fitfacts_31341e8 — RTM-2 fit facts for safetensors and .nexus (synthetic)

- **Date (UTC) / duration:** 2026-12-12T13:09:00Z / 56.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 31341e858187260a88db0bdb5c4c7ef1a6993d15 / not recorded
- **Area / components under test:** runtime-fitfacts (integration test)
- **Machine:** cloud container

## What was tested and why

fit_facts lib tests + rtm2_fit_facts_formats

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 56.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --lib fit_facts && cargo test -p nexus-runtime --test rtm2_fit_facts_formats

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_130900Z_runtime-fitfacts_31341e8`
