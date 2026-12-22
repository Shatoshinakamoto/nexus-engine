# 2026-12-22_120304Z_sites2-static_74d2846 — sites2 prototype: static checks again with automatic Git deployments switched off in the host settings

- **Date (UTC) / duration:** 2026-12-22T12:03:04Z / 1.7 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** 74d28468c4664ac45b3116c8b1ad0a70b18f0559 (plus uncommitted changes) / PR 529
- **Area / components under test:** sites2-static (build test)
- **Machine:** cloud container

## What was tested and why

The sites2 prototype after one change to its host settings: sites2/vercel.json now sets git.deploymentEnabled to false, and check.mjs requires it. Same three checks as run 2026-12-22_113259Z_sites2-static_ec0ad64: media copies against their sources and run manifests, committed pages against the templates, and the static checker over everything that would be published.

## How it was run

Working tree on top of the named commit (the change is committed together with this run). Three commands in order, each must exit 0: python3 -I sites2/tools/media.py --check; node sites2/tools/build.mjs --check; node sites2/tools/check.mjs. No network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All three commands exited 0. Passed is the number of commands; check.mjs prints its own count of single checks in logs/output.log.

passed 3, failed 0, skipped 0; exit code 0; duration 1.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I sites2/tools/media.py --check && node sites2/tools/build.mjs --check && node sites2/tools/check.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_120304Z_sites2-static_74d2846`
