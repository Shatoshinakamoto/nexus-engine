# 2026-12-08_215209Z_sitelearn_9649fba — nexus-runtime site learning routes + catdb regression

- **Date (UTC) / duration:** 2026-12-08T21:52:09Z / 60.0 s
- **Requested by / task or thread:** Build website learning into database model
- **Commit / branch / PR:** 9649fba9335bf730ecd54f4a07b57e30fb75fc88 / not recorded
- **Area / components under test:** sitelearn (integration test)
- **Machine:** cloud container

## What was tested and why

Runtime routes /v1/nexus/catdb/sites* (deny by default: catdb off, offline mode, sitelearn off; config ceilings; learn/in_progress; SSRF refusal; strict bodies; ticks; context from the learned page; provenance) and the existing catdb/dbrt HTTP test for regressions.

## How it was run

cargo test -p nexus-runtime --test sitelearn_http --test convert_dbrt_catdb_http on a cloud Linux container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 3, failed 0, skipped 0 (tests); exit code 0; duration 60.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9649fba9335b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_215209Z_sitelearn_9649fba`
