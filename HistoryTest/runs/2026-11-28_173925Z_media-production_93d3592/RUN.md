# 2026-11-28_173925Z_media-production_93d3592 — Workspace tests with audio generation

- **Date (UTC) / duration:** 2026-11-28T17:39:25Z / 108.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 93d3592eaa562014de6489a1acd2a14cf93aebe2 / not recorded
- **Area / components under test:** media-production (unit test)
- **Machine:** cloud container

## What was tested and why

cargo workspace tests and fetch_models unit tests after adding the MusicGen backend and the cc-by-nc-4.0 opt-in licence

## How it was run

cargo test --workspace

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 108.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `93d3592eaa56` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_173925Z_media-production_93d3592`
