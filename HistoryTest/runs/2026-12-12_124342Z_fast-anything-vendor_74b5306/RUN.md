# 2026-12-12_124342Z_fast-anything-vendor_74b5306 — fast-anything fork with serde_json 1.0.157 lock patch: verify, upstream tests, OSV, nexus e2e (mock model)

- **Date (UTC) / duration:** 2026-12-12T12:43:42Z / 114.8 s
- **Requested by / task or thread:** Plan native tools and integrations for NEXUS (NTI-39/40)
- **Commit / branch / PR:** 74b53065bb15ddcf55c11a6f598d85186b3f50f3 (plus uncommitted changes) / not recorded
- **Area / components under test:** fast-anything-vendor (integration test)
- **Machine:** cloud container

## What was tested and why

After adding LOCK_PATCHES (serde_json 1.0.154 -> 1.0.157 for RUSTSEC-2026-0649/0650/0659) to the sync tool: manifest verify, upstream build+tests on the patched lock, OSV.dev check of the patched lock, and the NTI-40 nexus <-> fast-anything plumbing run (MOCK scripted model; plumbing only).

## How it was run

Four steps run in sequence, each with its own exit code (rc flags); see command.txt. Container OpenJDK 21 (upstream Java tests need 22+).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 302, failed 2, skipped 0 (tests); exit code 1; duration 114.8 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

see command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124342Z_fast-anything-vendor_74b5306`
