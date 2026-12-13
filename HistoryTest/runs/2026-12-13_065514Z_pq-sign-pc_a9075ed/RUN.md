# 2026-12-13_065514Z_pq-sign-pc_a9075ed — NTI-PC-106: hybrid signatures for packs and lesson bundles

- **Date (UTC) / duration:** 2026-12-13T06:55:14Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a9075edb2fbb02ae6b2a05533242229d57474e8f / not recorded
- **Area / components under test:** pq-sign-pc (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

nexus-embodb and nexus-catdb release builds at a9075edb2, Windows 11, throw-away keys.

## How it was run

pack-key, lessons-export, icacls, opened copies, the Linux-signed pack and bundle with NEXUS_REQUIRE_PQ=1, and pack-export.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

PASS 13/13. All key files are owner-only with no inherited entries, opened keys are refused with bad_key, both Linux files are accepted, and the PC pack verifies here.

passed 13, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Every check passed.

## How to reproduce

Check out commit `a9075edb2fbb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/NTI-PC-106.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_065514Z_pq-sign-pc_a9075ed`
