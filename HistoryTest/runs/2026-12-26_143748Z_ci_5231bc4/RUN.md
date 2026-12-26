# 2026-12-26_143748Z_ci_5231bc4 — Quick checks of the Actions workflow, run locally (CSH-28, 47, 50, 54, 57)

- **Date (UTC) / duration:** 2026-12-26T14:37:48Z / 73.1 s
- **Requested by / task or thread:** Plan decentralized community sharing hub
- **Commit / branch / PR:** 5231bc4f6e2bd2c4554a82cc3466526f9d3eea45 / claude/project-thread-1v2ag8
- **Area / components under test:** ci (scan test)
- **Machine:** cloud container

## What was tested and why

Format, locked metadata, fourth-mode list, route coverage, roadmap links, conflict markers, docs tests, Python tests, packaging script tests.

## How it was run

The commands of .github/workflows/ci.yml, given as an artifact.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

See the log; every check has its own line.

passed 335, failed 0, skipped 6 (tests); exit code 0; duration 73.1 s.

## Failures and analysis

None hidden: the run is marked fail when a step fails.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash local-checks.sh

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/local-checks.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_143748Z_ci_5231bc4`
