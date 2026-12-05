# 2026-12-05_202509Z_runtime_8c51869 — Rerun of the one regression failure after correcting its stale safeguard count

- **Date (UTC) / duration:** 2026-12-05T20:25:09Z / 0.3 s
- **Requested by / task or thread:** native runtime thread, NRT-2b
- **Commit / branch / PR:** 8c51869c95190d1e8dc974deb174bc77ea1c532e (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

server::tests::test_fourth_mode_developer_api_endpoints_end_to_end failed in 2026-12-05_201752Z_runtime_8576f21 because it expected 13 safeguards; the drive-safeguards work (0cb14f69) added four storage safeguards on purpose. The assertion now expects 17; only this test is rerun (the other 1047 passed in that run and no other file changed).

## How it was run

cargo test --release -p nexus-runtime --lib test_fourth_mode_developer_api_endpoints_end_to_end

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8c51869c9519` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_202509Z_runtime_8c51869`
