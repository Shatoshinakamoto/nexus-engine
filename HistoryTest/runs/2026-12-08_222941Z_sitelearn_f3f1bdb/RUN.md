# 2026-12-08_222941Z_sitelearn_f3f1bdb — Runtime sitelearn HTTP test incl. settings merge route and stats op

- **Date (UTC) / duration:** 2026-12-08T22:29:41Z / 4.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** f3f1bdb997726952ebcae696c6e06eca98a5a67c / not recorded
- **Area / components under test:** sitelearn (integration test)
- **Machine:** cloud container

## What was tested and why

sitelearn_http: batch 2 ops plus /sites/settings merge (keeps trust keys, refuses them in body 422, ceiling 400) and stats

## How it was run

cargo test -p nexus-runtime --test sitelearn_http

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 4.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f3f1bdb99772` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_222941Z_sitelearn_f3f1bdb`
