# 2026-12-07_075539Z_settings-share-e2e_c03aaf6 — Settings share codes through a real P2P-AI gateway relay, incl. restart persistence

- **Date (UTC) / duration:** 2026-12-07T07:55:39Z / 17.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** c03aaf6a9a7759897cb794971fe25abb92e8f6cb / not recorded (test harness at 91b1e5ec)
- **Area / components under test:** settings-share-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

Open and keys relay modes, use limits, revoke, wrong key, and new section 6: shares survive a gateway restart with GATEWAY_SETTINGS_SHARES_DIR, use count kept, no plaintext on disk.

## How it was run

scripts/real/settings_share_e2e.sh with a gateway built from P2P-AI 91b1e5ec (GATEWAY_SETTINGS_SHARES_DIR), loopback only, random admin key via env.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 17.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

go build -o gateway ./P2P-AI-Gateways/Go/cmd/... in P2P-AI; bash scripts/real/settings_share_e2e.sh ./gateway claude-rust/target/debug/nexus-settings claude-rust/target/debug/nexus-develop

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_075539Z_settings-share-e2e_c03aaf6`
