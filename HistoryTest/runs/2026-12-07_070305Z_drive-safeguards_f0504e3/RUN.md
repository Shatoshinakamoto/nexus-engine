# 2026-12-07_070305Z_drive-safeguards_f0504e3 — DRV-6 ordered reader: unit tests, engine bit-identity, MoE regression

- **Date (UTC) / duration:** 2026-12-07T07:03:05Z / 32.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f0504e3f84aad388ed15649f443bb71d9987a3e1 (plus uncommitted changes) / not recorded
- **Area / components under test:** drive-safeguards (unit test)
- **Machine:** cloud container

## What was tested and why

New opt-in ordered reader (ordered_reader.rs) and its engine wiring: 5 unit tests (allow-listed switch, range planning, in-order reads and shutdown, never-blocking queue, rate cap), 1 engine test (off by default, bit-identical logits with the reader on, reader receives work, drop joins the reader) and the nns_moe regression tests (9).

## How it was run

cargo test -p nexus-runtime --lib ordered_reader; --test ordered_reader; --test nns_moe

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 15, failed 0, skipped 0 (tests); exit code 0; duration 32.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f0504e3f84aa` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_070305Z_drive-safeguards_f0504e3`
