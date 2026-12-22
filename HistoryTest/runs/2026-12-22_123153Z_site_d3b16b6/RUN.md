# 2026-12-22_123153Z_site_d3b16b6 — Public site: site-live publishing rule, workflow script tests and site checks

- **Date (UTC) / duration:** 2026-12-22T12:31:53Z / 22.6 s
- **Requested by / task or thread:** thread: update all project sites and visual labs
- **Commit / branch / PR:** d3b16b64c85a8d67dd20e6e7f9ea2f9933a3506d (plus uncommitted changes) / claude/project-thread-y2fgpw
- **Area / components under test:** site (integration test)
- **Machine:** cloud container

## What was tested and why

The new rule that only a real change under site/ is deployed: the bash step of .github/workflows/site-live.yml (8 tests with a stand-in gh), the site build and its link, header and ecosystem checks, the coverage audit and the roadmap link check.

## How it was run

node --test site/tools/site-live.test.mjs; node site/tools/check.mjs; node site/tools/check-ecosystem.mjs --site engine; python3 scripts/coverage-audit.py --check; python3 -I scripts/master-roadmap-check.py; python3 -I scripts/master-roadmap-inventory.py --check. No network, no GPU.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped 0; exit code 0; duration 22.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Run the same six commands from the repository root on this commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_123153Z_site_d3b16b6`
