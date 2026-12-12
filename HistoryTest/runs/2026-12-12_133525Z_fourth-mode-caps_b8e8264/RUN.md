# 2026-12-12_133525Z_fourth-mode-caps_b8e8264 — FM-PC-13b CAP-236 integration test with the real TPM

- **Date (UTC) / duration:** 2026-12-12T13:35:25Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** b8e8264d7 / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

cap236_tpm_sealed_master_key.

## How it was run

cargo test -p nexus-mesh --features tpm --test fourth_mode_mesh_tpm -- --nocapture --test-threads=1

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1 passed. curve P384, kdf Raw, blob 196 B. The test leaves its two fixed-name keys (NEXUS-Mesh-fmpc13-it-a/b-ecdh384) in the TPM by design.

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

The test passed.

## How to reproduce

Check out commit `b8e8264d7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tpm13b.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_133525Z_fourth-mode-caps_b8e8264`
