# 2026-12-01_105825Z_gpu-safety_586aa5d — GPU safety: shell core re-run after fixing the action table sizes

- **Date (UTC) / duration:** 2026-12-01T10:58:25Z / 4.1 s
- **Requested by / task or thread:** thread Desktop parity part 2
- **Commit / branch / PR:** 586aa5d02915f02d605dc2a9ee18294a8cf37f60 / #417
- **Area / components under test:** gpu-safety (unit test)
- **Machine:** cloud container

## What was tested and why

Only the part that failed in 2026-12-01_105316Z_gpu-safety_9fd5094: claude-rust-core with gpuAdapters added and gpuCheckStart sensitive.

## How it was run

cargo test -p claude-rust-core (claude-rust)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 185, failed 0, skipped 0 (tests); exit code 0; duration 4.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `586aa5d02915` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_105825Z_gpu-safety_586aa5d`
