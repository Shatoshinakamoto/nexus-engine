# 2026-12-26_150133Z_claude-rust_2ccec09 — Choose your IDE on Windows: 24 tests and a real start of a stand-in program

- **Date (UTC) / duration:** 2026-12-26T15:01:33Z / not recorded
- **Requested by / task or thread:** FocusQueue and Kairos-IDE concepts plan
- **Commit / branch / PR:** 2ccec09fc1e183dd1a32b7787b1dc18b0815a73c / not recorded
- **Area / components under test:** claude-rust (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

The Windows-only parts of FQK-3: a held file cannot be replaced, access rights, the normal environment, and a real start of a stand-in program.

## How it was run

Built from the public branch on a Windows PC in a normal PowerShell without administrator rights. The temporary folder was limited to the person and the system first.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

24 of 24 tests passed; the six start checks printed ok. The started program received 53 environment names.

passed 24, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `2ccec09fc1e1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fqk-ide-part1.txt`: log of the run
- `logs/fqk-ide-part2.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_150133Z_claude-rust_2ccec09`
