# 2026-12-13_122751Z_runtime_595d7e9 — real fit answer for a library model, written as the UI fixture

- **Date (UTC) / duration:** 2026-12-13T12:27:51Z / 1.8 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 595d7e96 / not recorded
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

tests/library_dirs.rs with NEXUS_FIT_FIXTURE_OUT: real GET /nexus/models/fit answer for hf--acme--fit (synthetic GGUF) saved as claude-ui/tests/fixtures/runtime-fit-response.json

## How it was run

NEXUS_FIT_FIXTURE_OUT=<file> cargo test -p nexus-runtime --test library_dirs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 1.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `595d7e96` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_122751Z_runtime_595d7e9`
