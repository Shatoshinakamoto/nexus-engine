# 2026-12-19_124238Z_fourth-mode-caps_4801f87 — Domain XIV GET/proxy cells: header SLA, GET dry run, schema-triggered envelope

- **Date (UTC) / duration:** 2026-12-19T12:42:38Z / 28.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 4801f8784a86a6ef3dd19d6aa9319bc89252f2e1 (plus uncommitted changes) / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Full runtime and proxy XIV layer suites plus router_builds after GET dry run, header SLA grid tests and the API-shape envelope fix

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 59, failed 0, skipped 0 (tests); exit code 0; duration 28.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4801f8784a86` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-19_124238Z_fourth-mode-caps_4801f87`
