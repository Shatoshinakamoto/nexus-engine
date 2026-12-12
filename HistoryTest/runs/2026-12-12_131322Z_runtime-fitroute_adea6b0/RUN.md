# 2026-12-12_131322Z_runtime-fitroute_adea6b0 — RTM-2 fit route basis labels

- **Date (UTC) / duration:** 2026-12-12T13:13:22Z / 0.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** adea6b03224793864cc533d121d00d2cae2849fa / not recorded
- **Area / components under test:** runtime-fitroute (integration test)
- **Machine:** cloud container

## What was tested and why

GET /v1/nexus/fit after RTM-2: GGUF keeps basis gguf-header; safetensors/.nexus readers dispatch by content

## How it was run

cargo test fit_route_http + rtm2_fit_facts_formats

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0; exit code 0; duration 0.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `adea6b032247` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_131322Z_runtime-fitroute_adea6b0`
