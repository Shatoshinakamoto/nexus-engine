# 2026-11-30_081354Z_runtime_652e845 — nexus-runtime suite after merging main into NT-03b

- **Date (UTC) / duration:** 2026-11-30T08:13:54Z / 151.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 652e845 / claude/project-thread-ys5ujq
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

full nexus-runtime lib + bin suite plus passive_server, passive_cli after merging main (sweep modes, retrieval settings)

## How it was run

cargo test -p nexus-runtime --lib --bins; --test passive_server --test passive_cli

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 705, failed 0, skipped 3 (tests); exit code 0; duration 151.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `652e845` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_081354Z_runtime_652e845`
