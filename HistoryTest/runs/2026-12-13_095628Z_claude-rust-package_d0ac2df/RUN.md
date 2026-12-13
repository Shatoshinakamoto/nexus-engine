# 2026-12-13_095628Z_claude-rust-package_d0ac2df — Installer PATH hooks: static checks + makensis compile

- **Date (UTC) / duration:** 2026-12-13T09:56:28Z / 0.1 s
- **Requested by / task or thread:** NTI-PC-8
- **Commit / branch / PR:** d0ac2dff7439a3e301c3cbc12fce73deb7654efe (plus uncommitted changes) / not recorded
- **Area / components under test:** claude-rust-package (unit test)
- **Machine:** cloud container

## What was tested and why

NTI-PC-8 finding: nexus not on PATH after the per-user NSIS install. Static tests of the NSIS PATH macro and the MSI Environment fragment; the hooks file compiles with makensis (Linux).

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `d0ac2dff7439` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_095628Z_claude-rust-package_d0ac2df`
