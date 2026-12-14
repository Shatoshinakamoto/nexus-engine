# 2026-12-14_045852Z_ngc-study-nti130_f709a52 — NTI-130: NGC catalog census (formats NEXUS could run)

- **Date (UTC) / duration:** 2026-12-14T04:58:52Z / 12.4 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** f709a52c54aac6237e56dfd1867b4181978b71aa / not recorded
- **Area / components under test:** ngc-study-nti130 (other test)
- **Machine:** cloud container

## What was tested and why

Decide whether Discover should list NVIDIA NGC models or only link out: count catalog models by framework label and GGUF label.

## How it was run

scripts/research/nti130_ngc_census.py: anonymous paged search of the public catalog (counts only).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 12.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/research/nti130_ngc_census.py

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_045852Z_ngc-study-nti130_f709a52`
