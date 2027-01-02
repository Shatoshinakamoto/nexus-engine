# 2026-12-26_175914Z_runtime_a6430bb — The two runtime test files that stopped for lack of disk, again

- **Date (UTC) / duration:** 2026-12-26T17:59:14Z / 148.0 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** a6430bb76db4a9d813401f492e1becf0f66c94db / not recorded
- **Area / components under test:** runtime (other test)
- **Machine:** cloud container

## What was tested and why

desktop_routes and desktop_tasks_server after freeing disk; no file under crates changed since

## How it was run

cargo test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 148.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a6430bb76db4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_175914Z_runtime_a6430bb`
