# 2026-12-21_194459Z_runtime-mirage_9ba19b0 — Mirage official adapter offline + fixed error hints; strict route check

- **Date (UTC) / duration:** 2026-12-21T19:44:59Z / 0.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9ba19b0ee5685355a0de0e83e93fd523ac3f6bf6 / not recorded
- **Area / components under test:** runtime-mirage (integration test)
- **Machine:** cloud container

## What was tested and why

vision_mirage unit tests (new failure-code test, HF_HUB_OFFLINE in telemetry test); live route_check.sh with EXPECT_OFFICIAL=error (cloud has no cactus package) and a negative run with EXPECT_OFFICIAL=ok that must fail; CLI error hint

## How it was run

cargo test -p nexus-runtime --lib -- vision_mirage neuro_elastic; route_check.sh x2 on loopback; nexus-mirage describe --engine official with plain python3

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

unit 32 passed 1 ignored; route_check EXPECT_OFFICIAL=error 9/9; EXPECT_OFFICIAL=ok 8/9 as expected (strict check rejects an error answer); CLI prints mirage-official-package-missing with its fixed hint

passed 32, failed 0, skipped 1 (tests); exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9ba19b0ee568` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/cli_official_error.txt`: log of the run
- `logs/output.log`: log of the run
- `logs/route.log`: log of the run
- `logs/route_ok_neg.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-21_194459Z_runtime-mirage_9ba19b0`
