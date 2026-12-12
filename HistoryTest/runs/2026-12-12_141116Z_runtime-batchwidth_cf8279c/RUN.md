# 2026-12-12_141116Z_runtime-batchwidth_cf8279c — PRC-45b batch width + width costs (tests)

- **Date (UTC) / duration:** 2026-12-12T14:11:16Z / 1.6 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** cf8279c175acd6f5bced667995f894aa3557fc5b / not recorded
- **Area / components under test:** runtime-batchwidth (integration test)
- **Machine:** cloud container

## What was tested and why

fibonacci_argmax on unimodal curves, bounded measurements on a synthetic model, engine seeding, measured-card width fields signed/validated

## How it was run

cargo test -p nexus-runtime --lib batch_width fit_card; --test prc45b_batch_width

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 12, failed 0, skipped 0 (tests); exit code 0; duration 1.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `cf8279c175ac` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_141116Z_runtime-batchwidth_cf8279c`
