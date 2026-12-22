# 2026-12-22_181206Z_site_69c13e9 — Public site and compose file after the build instructions were corrected

- **Date (UTC) / duration:** 2026-12-22T18:12:06Z / 79.6 s
- **Requested by / task or thread:** Update all project sites and visual labs
- **Commit / branch / PR:** 69c13e9c9d66f953c428b45b10c2696439db8858 / not recorded
- **Area / components under test:** site (e2e test)
- **Machine:** cloud container

## What was tested and why

The whole site after the clone steps, the Rust version and the credits page changed, and whether Docker Compose accepts docker-compose.yml with the nexus-database folder. No image was built.

## How it was run

node --test on the site tools, check.mjs, check-ecosystem.mjs, docker compose config.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 53, failed 0, skipped 0 (tests); exit code 0; duration 79.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

node --test site/tools/*.test.mjs && node site/tools/check.mjs && node site/tools/check-ecosystem.mjs --site engine && docker compose config --quiet

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_181206Z_site_69c13e9`
