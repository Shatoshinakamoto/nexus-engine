# 2026-12-22_115729Z_site_64030f7 — Site checks after merging main: build check, cross-site links, route coverage, roadmap inventory, E2E suite validation

- **Date (UTC) / duration:** 2026-12-22T11:57:29Z / 22.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 64030f76427ab4d0fc4f9de2cb182f720df46a60 / PR #528
- **Area / components under test:** site (build test)
- **Machine:** cloud container

## What was tested and why

The public site and its docs after merging origin/main into the site branch: page and link check, cross-site link check, scope coverage audit, master roadmap inventory freshness and E2E suite validation.

## How it was run

bash -c running site/tools/check.mjs, site/tools/check-ecosystem.mjs --site engine, scripts/coverage-audit.py --check, scripts/master-roadmap-inventory.py --check and tests/e2e/run_e2e.py --validate-suite

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 22.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out the commit, then run the command in command.txt from the repository root.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_115729Z_site_64030f7`
