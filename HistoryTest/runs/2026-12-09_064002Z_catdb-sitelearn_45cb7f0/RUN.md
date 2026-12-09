# 2026-12-09_064002Z_catdb-sitelearn_45cb7f0 — Bundle signing key permissions (catdb lessons, sitelearn) cloud

- **Date (UTC) / duration:** 2026-12-09T06:40:02Z / 39.8 s
- **Requested by / task or thread:** Design embodied-AI database architectures
- **Commit / branch / PR:** 45cb7f095a955b4d0027ee90dc7b9c5eb79e1834 / not recorded
- **Area / components under test:** catdb-sitelearn (unit test)
- **Machine:** cloud container

## What was tested and why

catdb and sitelearn suites after the Windows owner-only key ACL fix; new key_permissions test in each crate (folder created, 0600 on Unix; icacls checks run on Windows only).

## How it was run

cargo test -p nexus-catdb -p nexus-sitelearn; Windows module type-checked + clippy for x86_64-pc-windows-msvc in a scratch crate.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 84, failed 0, skipped 0 (tests); exit code 0; duration 39.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `45cb7f095a95` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_064002Z_catdb-sitelearn_45cb7f0`
