# 2026-11-25_004338Z_nexus-detect_3b77f16 — Workspace tests with UNX-DET-03 fingerprints on real headers

- **Date (UTC) / duration:** 2026-11-25T00:43:38Z / 62.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 3b77f16c0403cef1de7fc6de7b165a75b608fd3b / not recorded
- **Area / components under test:** nexus-detect (unit test)
- **Machine:** cloud container

## What was tested and why

cargo test for the whole workspace after adding fingerprint.rs, GGUF tensor descriptors and the 16 header-only fixtures in tests/fixtures/unx-headers

## How it was run

cargo test --workspace on the cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 330, failed 0, skipped 4 (tests); exit code 0; duration 62.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3b77f16c0403` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-25_004338Z_nexus-detect_3b77f16`
