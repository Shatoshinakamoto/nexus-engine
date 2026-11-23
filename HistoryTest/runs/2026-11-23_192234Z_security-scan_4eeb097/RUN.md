# 2026-11-23_192234Z_security-scan_4eeb097 — osv-scanner on claude-rust/Cargo.lock

- **Date (UTC) / duration:** 2026-11-23T19:22:34Z / 1.4 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Rust port step: Tauri app)
- **Commit / branch / PR:** 4eeb097aade8bd919c5779a147a3adcd9aa31360 / claude/project-thread-4nhwej
- **Area / components under test:** security-scan (scan test)
- **Machine:** cloud container

## What was tested and why

Known vulnerabilities and advisories for every package in claude-rust/Cargo.lock (565 packages: the core crate, Tauri 2.12.7 and their dependencies), live from the OSV database.

## How it was run

osv-scanner 2.7.1: osv-scanner scan source --lockfile claude-rust/Cargo.lock --format table. Exit code 1 means at least one advisory matched.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 1.4 s.

## Failures and analysis

Not a product fault to fix here: glib 0.18 comes with gtk 0.18, which Tauri 2.12.7 (newest stable) and webkit2gtk 2.0 require. grep over every dependency's source found no caller of VariantStrIter or Variant::array_iter_str outside glib's own tests (2026-11-23).

## Verdict: partial

The command ended with exit code 1.

## How to reproduce

Check out commit `4eeb097aade8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_192234Z_security-scan_4eeb097`
