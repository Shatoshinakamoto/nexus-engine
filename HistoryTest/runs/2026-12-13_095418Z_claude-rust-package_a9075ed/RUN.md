# 2026-12-13_095418Z_claude-rust-package_a9075ed — NTI-PC-8: NSIS install with the CLI and fast-anything, first half

- **Date (UTC) / duration:** 2026-12-13T09:54:18Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a9075edb2fbb02ae6b2a05533242229d57474e8f / not recorded
- **Area / components under test:** claude-rust-package (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus-desktop 0.1.0 NSIS installer built from a9075edb2, over an existing 0.1.0 install, Windows 11.

## How it was run

package.mjs with --services, --cli and --fast-anything; silent per-user install; checks of files, handler, PATH and nexus fast --version.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

PARTIAL, 6 passed, 1 failed. The installer builds and installs per user without an admin prompt, leaves the app data unchanged, and ships all programs. nexus fast --version gives fast-anything 1.8.2 by full path. nexus is not on PATH after the install, so the documented new-terminal check fails.

passed 6, failed 1, skipped 1.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

Install works; PATH step fails; window half not run.

## How to reproduce

Check out commit `a9075edb2fbb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nti8-install.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_095418Z_claude-rust-package_a9075ed`
