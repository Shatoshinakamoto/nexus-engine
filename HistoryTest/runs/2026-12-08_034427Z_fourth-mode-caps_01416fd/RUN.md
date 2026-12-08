# 2026-12-08_034427Z_fourth-mode-caps_01416fd — Fourth mode CAP contracts: XII-XIII extended rows

- **Date (UTC) / duration:** 2026-12-08T03:44:27Z / 486.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 01416fdf2a480cfa3826ebf7e0fe83a58d1c3d1b / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

Every FM-V contract test file; XII-XIII extended rows: five new topics (airlock magic bytes, OCR firewall, PTY+DWARF+PCAP, lock order+cancel-safety, posture seal) and shared qualities q5 telemetry, q6 tenant, q8 power, q9 divergence; DWARF reader checked against gcc + llvm-dwarfdump

## How it was run

cargo test per TEST_FILES entry, --test-threads=1, cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 598, failed 0, skipped 0 (tests); exit code 0; duration 486.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `01416fdf2a48` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_034427Z_fourth-mode-caps_01416fd`
