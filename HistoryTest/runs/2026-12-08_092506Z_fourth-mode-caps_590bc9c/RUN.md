# 2026-12-08_092506Z_fourth-mode-caps_590bc9c — Domain XIV: CAP-534/535/536 + quality layer over 39 endpoints (targeted)

- **Date (UTC) / duration:** 2026-12-08T09:25:06Z / 14.6 s
- **Requested by / task or thread:** thread Finish fourth-mode Domain XIV
- **Commit / branch / PR:** 590bc9ca6265c8438cd79165472f70bf4330ce18 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

CAP-534 convert/stream, CAP-535 harvest/teacher, CAP-536 chimera/graft and the xiv_layer quality columns (3,4,5,7,9,11,18) on every existing grid endpoint.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 15, failed 0, skipped 0 (tests); exit code 0; duration 14.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `590bc9ca6265` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_092506Z_fourth-mode-caps_590bc9c`
