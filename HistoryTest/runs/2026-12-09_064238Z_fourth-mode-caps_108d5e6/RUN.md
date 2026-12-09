# 2026-12-09_064238Z_fourth-mode-caps_108d5e6 — Domain XIV batch 9 mutual Ed25519

- **Date (UTC) / duration:** 2026-12-09T06:42:38Z / 12.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 108d5e626abdc2cfef8857a3aabe925b02401a03 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Quality 2 mutual Ed25519 client auth on runtime and proxy grid routes; layer tests re-run

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 17, failed 0, skipped 0 (tests); exit code 0; duration 12.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `108d5e626abd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_064238Z_fourth-mode-caps_108d5e6`
