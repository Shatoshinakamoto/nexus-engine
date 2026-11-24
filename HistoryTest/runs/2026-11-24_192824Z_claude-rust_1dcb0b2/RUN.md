# 2026-11-24_192824Z_claude-rust_1dcb0b2 — PC: version resource, unsigned MSI and MSI inspection for SignPath

- **Date (UTC) / duration:** 2026-11-24T19:28:24Z / 534.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1dcb0b2531018364bdedd7558041c1a6a1f3c48a / not recorded
- **Area / components under test:** claude-rust (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Windows build of the services' version resource, packaging tests, an unsigned MSI build and external-signing.mjs inspect on it

## How it was run

Remote Control session on the owner's PC in a throwaway worktree; steps in the artifact

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

tests 26/27 (Windows path expectation, fixed after), version resources correct, MSI built, inspect OK

passed 6, failed 1, skipped 0; duration 534.0 s.

## Failures and analysis

external-signing options test expected POSIX paths on Windows; one rustc access-violation crash on the first cargo build, passed on retry with -j 4

## Verdict: partial

The SignPath job's Windows parts cannot run in the Linux cloud

## How to reproduce

Check out commit `1dcb0b253101` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-signpath.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_192824Z_claude-rust_1dcb0b2`
