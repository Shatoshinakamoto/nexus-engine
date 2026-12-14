# 2026-12-13_095223Z_vendor-crlf_7bcd297 — Vendored trees survive a core.autocrlf=true checkout (.gitattributes -text)

- **Date (UTC) / duration:** 2026-12-13T09:52:23Z / 61.2 s
- **Requested by / task or thread:** Windows installer build
- **Commit / branch / PR:** 7bcd297553a9fa3cb61ef7ff17f2d25681044076 / not recorded
- **Area / components under test:** vendor-crlf (integration test)
- **Machine:** cloud container

## What was tested and why

Windows PC installer build found 161/162 fast-anything files checked out as CRLF and the manifest check failing. Reproduced on Linux with core.autocrlf=true before the fix (fast-anything 161 mismatched, agency-agents 308), verified after the fix (0/0), and checked the CRLF hint and the re-checkout recipe on a checkout made before the fix.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 61.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7bcd297553a9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/crlfrun/crlf_check.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_095223Z_vendor-crlf_7bcd297`
