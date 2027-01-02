# 2027-01-02_134739Z_studio-media_6fe90be — Studio media tools card

- **Date (UTC) / duration:** 2027-01-02T13:47:39Z / 150.4 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 6fe90be6c91c2d4cf7c8f12c5497fdd04fe40baa (plus uncommitted changes) / studio-media-tools
- **Area / components under test:** studio-media (e2e test)
- **Machine:** cloud container

## What was tested and why

claude-ui type check, tests, i18n and build; claude-rust core tests and parity; every flow the card builds checked by a real nexus-runtime, one run to a result; coverage, docs and roadmap checks

## How it was run

the listed repository commands; the runtime check posts each built flow to /v1/nexus/media/flow/check on a local nexus-runtime with an empty models folder

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 960, failed 0, skipped 2 (tests); exit code 1; duration 150.4 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `6fe90be6c91c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_134739Z_studio-media_6fe90be`
