# 2026-12-08_221513Z_sitelearn_29e1ac8 — Site learning batch 2: crate unit + e2e tests (sitemaps, passages, changes, quota, bundles, intent)

- **Date (UTC) / duration:** 2026-12-08T22:15:13Z / 34.5 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 29e1ac89e2d4fb9802c3e07ca96d9c36cdac256d / not recorded
- **Area / components under test:** sitelearn (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-sitelearn unit tests and two end-to-end suites against a local test site: SL-3 sitemaps + lastmod refresh, SL-5 passages, SL-8 changes + deleted pages, SL-6 page quota, SL-7 signed bundle export/import (trusted, untrusted, tampered), SL-2 intent

## How it was run

cargo test -p nexus-sitelearn

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 39, failed 0, skipped 0 (tests); exit code 0; duration 34.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `29e1ac89e2d4` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_221513Z_sitelearn_29e1ac8`
