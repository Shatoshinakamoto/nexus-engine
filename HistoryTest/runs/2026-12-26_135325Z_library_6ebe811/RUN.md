# 2026-12-26_135325Z_library_6ebe811 — Open library: live run after the download-all fix

- **Date (UTC) / duration:** 2026-12-26T13:53:25Z / 46.9 s
- **Requested by / task or thread:** thread: Build a public book and dataset library
- **Commit / branch / PR:** 6ebe8116d94abe964b15759f02bb04360f900697 / claude/project-thread-68pavo
- **Area / components under test:** library (integration test)
- **Machine:** cloud container

## What was tested and why

Same live steps as the run before: searches on seven sources, Europe PMC download all (HTML refused with 403 must be skipped, XML kept) and learn, GitHub README refused for teaching without share-alike and taught with it, forget, read-only Ensembl query.

## How it was run

Debug build of nexus-library, fresh temporary library and catdb, the cloud container's HTTPS proxy and CA file; the library paces each source itself.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 46.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6ebe8116d94a` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_135325Z_library_6ebe811`
