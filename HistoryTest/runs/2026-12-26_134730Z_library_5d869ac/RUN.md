# 2026-12-26_134730Z_library_5d869ac — Open library: live search, preview, download, learn, refusals and public SQL

- **Date (UTC) / duration:** 2026-12-26T13:47:30Z / 23.6 s
- **Requested by / task or thread:** thread: Build a public book and dataset library
- **Commit / branch / PR:** 5d869ac2d1f35f2bda2d12ba2a33c588ec862fee / claude/project-thread-68pavo
- **Area / components under test:** library (integration test)
- **Machine:** cloud container

## What was tested and why

Real calls to the seven public sources through their documented APIs, one Europe PMC article and one GitHub README downloaded and taught into a fresh catdb, the GPL README refused without the share-alike switch and taught with it, forget, and a read-only Ensembl query.

## How it was run

Debug build of nexus-library, fresh temporary library and catdb, system HTTPS proxy of the cloud container with its CA file; the library paces each source itself.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 23.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5d869ac2d1f3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_134730Z_library_5d869ac`
