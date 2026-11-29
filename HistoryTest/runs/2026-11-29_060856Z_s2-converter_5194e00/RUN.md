# 2026-11-29_060856Z_s2-converter_5194e00 — S2 converter, SentencePiece reader: unit and integration suites

- **Date (UTC) / duration:** 2026-11-29T06:08:56Z / 64.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5194e00f1e4bbbeec00c8db91605c4e7da793dd1 / claude/project-thread-yvsmdq
- **Area / components under test:** s2-converter (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime lib + runtime_integration + tag_routes, nexus-ollama (incl. spm tests), clippy, after the MA-10 converter and MA-20 tokenizer changes

## How it was run

bash s2_suites.sh (cargo test -q, cargo clippy)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 687, failed 0, skipped 6 (tests); exit code 0; duration 64.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5194e00f1e4b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_060856Z_s2-converter_5194e00`
