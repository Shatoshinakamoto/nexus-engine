# 2026-12-13_062909Z_nti119-real-modelscope_6964edd — NTI-118/119 real ModelScope gate: search, file list, verified 49 MB GGUF download, wrong digest refused

- **Date (UTC) / duration:** 2026-12-13T06:29:09Z / 10.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 6964edd993ccb691981038d9b690c3b2facbce4e / not recorded
- **Area / components under test:** nti119-real-modelscope (integration test)
- **Machine:** cloud container

## What was tested and why

Real ModelScope search finds Embedding-GGUF/nomic-embed-text-v1.5-GGUF; file list keeps only SHA-256 files; Q2_K GGUF downloaded through the production download manager as a ModelScope job with redirects checked per hop; SHA-256 equals ModelScope's; a wrong digest ends failed with no file.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 10.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `6964edd993cc` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_062909Z_nti119-real-modelscope_6964edd`
