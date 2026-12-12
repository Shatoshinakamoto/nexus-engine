# 2026-12-12_215612Z_security-scan_db12455 — NTI-2 close-out: OSV check of the whole Cargo.lock (PDF crates pdf-inspector 1.27.2, lopdf 0.45.0, ttf-parser 0.25.1)

- **Date (UTC) / duration:** 2026-12-12T21:56:12Z / 1.5 s
- **Requested by / task or thread:** NTI-72 thread
- **Commit / branch / PR:** db124555eeede13fc7a2b939bb75c10cdf308638 / not recorded
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

NTI-2 gate asks for a CVE check of the PDF crate; OSV.dev batch query over every crates.io package in Cargo.lock

## How it was run

python3 scripts/research/osv_cargo_lock.py Cargo.lock

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 1.5 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

Check out commit `db124555eeed` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_215612Z_security-scan_db12455`
