# 2026-12-12_132813Z_mesh_561ffa6 — FM-PC-13 TPM key sealing with the real TPM

- **Date (UTC) / duration:** 2026-12-12T13:28:13Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 561ffa625 / not recorded
- **Area / components under test:** mesh (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

CAP-236 after the ECDH rebuild, on an AMD firmware TPM 2.0.

## How it was run

hwkey tests with --features tpm, then nexus-mesh status on a throwaway node: create, reopen, copy with another TPM key, copy with the same key. A second key name stands in for a second PC, which was not available.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

curve P384, kdf Raw, blob 196 B. 4 of 4 unit tests pass, including the real TPM round trip. Create: master.key.tpm written, no clear master.key. Reopen: works, blob hash unchanged. Copy with another TPM key: refused with tpm_unseal. Copy with the same key: opens. Keys are not exportable. The 4 test keys were deleted; none remain.

passed 8, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

All four steps behaved as the check describes.

## How to reproduce

Check out commit `561ffa625` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tpm2.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_132813Z_mesh_561ffa6`
