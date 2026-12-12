# 2026-12-12_133902Z_runtime-llamafile_9bd34dd — PRC-12b llamafile direct load (synthetic + unit)

- **Date (UTC) / duration:** 2026-12-12T13:39:02Z / 1.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 9bd34ddc5a69dfe918cd5253a0d01e4012997cff / not recorded
- **Area / components under test:** runtime-llamafile (integration test)
- **Machine:** cloud container

## What was tested and why

llamafile ZIP member finder (absolute/relative/ZIP64 offsets, refusals) and direct load equal to the GGUF; opt-in listing; nexus-ollama lib suite after the GgufFile::open_member refactor

## How it was run

cargo test -p nexus-ollama --lib; cargo test -p nexus-runtime --test prc12b_llamafile

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 176, failed 0, skipped 0 (tests); exit code 0; duration 1.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9bd34ddc5a69` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_133902Z_runtime-llamafile_9bd34dd`
