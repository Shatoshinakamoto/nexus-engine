# 2026-12-26_225756Z_runtime_46fad5e — Format, lint and runtime tests after the merge

- **Date (UTC) / duration:** 2026-12-26T22:57:56Z / 812.7 s
- **Requested by / task or thread:** easy-use-ui
- **Commit / branch / PR:** 46fad5ea9de6d8ec07f4961c59912de0f0053a06 / not recorded
- **Area / components under test:** runtime (other test)
- **Machine:** cloud container

## What was tested and why

Rust format, clippy and the runtime and proxy tests that touch files both sides changed

## How it was run

post.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2238, failed 0, skipped 13 (tests); exit code 0; duration 812.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `46fad5ea9de6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.nxs`: every timed run as a sheet; `nexus-sheet print` recalculates the statistics
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_225756Z_runtime_46fad5e`
