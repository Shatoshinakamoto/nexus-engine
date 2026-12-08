# 2026-12-08_215143Z_sitelearn_9649fba — nexus-sitelearn unit + end-to-end tests (local test site)

- **Date (UTC) / duration:** 2026-12-08T21:51:43Z / 17.9 s
- **Requested by / task or thread:** Build website learning into database model
- **Commit / branch / PR:** 9649fba9335bf730ecd54f4a07b57e30fb75fc88 / not recorded
- **Area / components under test:** sitelearn (integration test)
- **Machine:** cloud container

## What was tested and why

Site learning engine: config ceilings, SSRF guard (URL + address), robots.txt (RFC 9309), HTML extraction, secret scrubbing, and end-to-end crawls of a local test site: dedupe/window, pacing, scope, noindex, redirects, size cap, conditional refresh, provenance, forget, quota, budget, failed-site retry.

## How it was run

cargo test -p nexus-sitelearn on a cloud Linux container; loopback test server reached only through the test-only insecure_allow_private_hosts exception.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 27, failed 0, skipped 0 (tests); exit code 0; duration 17.9 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_215143Z_sitelearn_9649fba`
