# 2026-12-20_073320Z_fourth-mode-vii_5413904 — FM-PC-VII-3: TPM-keyed page-encrypted state database (CAP-280)

- **Date (UTC) / duration:** 2026-12-20T07:33:20Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5413904ec6537ecb4af1bf636d6fb709e095bfc0 / not recorded
- **Area / components under test:** fourth-mode-vii (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

fourth_mode_vii_tpm_state_db with features tpm,sqlite-nx on the PC's TPM.

## How it was run

cargo test --locked -p nexus-mesh --features tpm,sqlite-nx --test fourth_mode_vii_tpm_state_db -- --nocapture --test-threads=1

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

1 passed: image 342,322 B, sealed key 196 B.

passed 1, failed 0, skipped 0.

## Failures and analysis

None recorded.

## Verdict: pass

Passes on the real TPM.

## How to reproduce

Check out commit `5413904ec653` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fm-pc-vii-3.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_073320Z_fourth-mode-vii_5413904`
