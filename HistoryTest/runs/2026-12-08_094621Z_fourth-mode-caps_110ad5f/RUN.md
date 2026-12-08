# 2026-12-08_094621Z_fourth-mode-caps_110ad5f — Domain XIV batch 2: quality columns over 59 endpoints (targeted)

- **Date (UTC) / duration:** 2026-12-08T09:46:21Z / 148.6 s
- **Requested by / task or thread:** thread Finish fourth-mode Domain XIV
- **Commit / branch / PR:** 110ad5f8943854d0a79ff38769dc94063d54ce24 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Quality columns 3,4,5,7,9,11,18 over the 59 existing grid endpoints; own tests of the 20 new endpoints.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 0 (tests); exit code 0; duration 148.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `110ad5f89438` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_094621Z_fourth-mode-caps_110ad5f`
