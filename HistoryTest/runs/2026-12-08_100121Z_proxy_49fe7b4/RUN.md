# 2026-12-08_100121Z_proxy_49fe7b4 — ARTEX arm's-length adapter e2e socket test (ARX-7)

- **Date (UTC) / duration:** 2026-12-08T10:01:21Z / 116.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 49fe7b42 / claude/artex-e2e-1796724065
- **Area / components under test:** proxy (integration test)
- **Machine:** cloud container

## What was tested and why

ArtexClient over a real loopback HTTP server: bearer header (CWE-522), task body shape + NEXUS authorization assertion, response parse, MAX_BODY cap (CWE-400), fail-closed non-2xx (CWE-703/209)

## How it was run

cargo test -p nexus-proxy --test artex_adapter_e2e

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 5, failed 0, skipped 0 (tests); exit code 0; duration 116.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -p nexus-proxy --test artex_adapter_e2e

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_100121Z_proxy_49fe7b4`
