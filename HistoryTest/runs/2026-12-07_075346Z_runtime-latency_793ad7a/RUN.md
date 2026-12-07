# 2026-12-07_075346Z_runtime-latency_793ad7a — nexus-runtime full test suite with the prefix cache on by default (LC-40)

- **Date (UTC) / duration:** 2026-12-07T07:53:46Z / 527.7 s
- **Requested by / task or thread:** Find latency improvements (LC-40)
- **Commit / branch / PR:** 793ad7a30f734138ef1fa8bc6e97dc33fc5a9e38 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-latency (unit test)
- **Machine:** cloud container

## What was tested and why

Turning the prompt-prefix cache on by default changes the serving path of every engine; the whole runtime suite (lib + integration tests) must stay green, and tests that assumed it off would show here.

## How it was run

cargo test --release -p nexus-runtime (all targets), NEXUS_GROWTH_MIN_FREE_GIB=1 (cloud disk floor, see project notes)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1326, failed 6, skipped 8 (tests); exit code 101; duration 527.7 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `793ad7a30f73` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_075346Z_runtime-latency_793ad7a`
