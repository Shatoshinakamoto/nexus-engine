# 2026-11-29_052451Z_workshop_8c2f38b — Workshop real jobs: unit, route and parity suites

- **Date (UTC) / duration:** 2026-11-29T05:24:51Z / 33.4 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 8c2f38baae4626123eb424737e3013f162cbbb31 / claude/project-thread-yvsmdq
- **Area / components under test:** workshop (integration test)
- **Machine:** cloud container

## What was tested and why

Workshop Fuse/Convert/Compose/Provenance/notes wired to real runtime jobs (mock audit MA-05..MA-09); new bridge actions modelsFuse, jobGet, jobResult; label keyed by path; native job records listed

## How it was run

runtime lib + tag_routes/fuse_native/native_backends tests, claude-ui npm test + tsc, claude-rust-core tests, parity fixture regeneration

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 181, failed 0, skipped 0 (tests); exit code 0; duration 33.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8c2f38baae46` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_052451Z_workshop_8c2f38b`
