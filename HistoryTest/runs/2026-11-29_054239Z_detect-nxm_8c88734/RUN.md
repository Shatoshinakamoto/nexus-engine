# 2026-11-29_054239Z_detect-nxm_8c88734 — Detection of .nexus/.nxm containers (MA-19) + regression suites

- **Date (UTC) / duration:** 2026-11-29T05:42:39Z / 64.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8c88734f24e56e02dabf436fe5705ddda7273524 / claude/project-thread-yvsmdq
- **Area / components under test:** detect-nxm (integration test)
- **Machine:** cloud container

## What was tested and why

text.decoder.nexus fingerprint, UniversalContainer::open_from_handle, manifest facts in tags.rs; explain of .nexus v1 and .nxm v2 fixtures

## How it was run

nexus-detect, nexus-ollama lib, nexus-runtime lib + route tests, clippy, claude-ui tests

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 184, failed 0, skipped 0 (tests); exit code 0; duration 64.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8c88734f24e5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_054239Z_detect-nxm_8c88734`
