# 2026-12-07_053048Z_settings-share-e2e_e9565f4 — Share codes end to end through a real P2P-AI gateway relay

- **Date (UTC) / duration:** 2026-12-07T05:30:48Z / 1.4 s
- **Requested by / task or thread:** thread: Add project settings export and share codes
- **Commit / branch / PR:** e9565f4f11d9b4657ccc2a413447ae3592eba89e / not recorded
- **Area / components under test:** settings-share-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

16-character share codes from a real redacted export: share to an open relay, use limit, revoke (wrong and right token), passphrase shares, keys-mode relay with and without a key, single-use preview with -o then apply, project and standing rule arrive on an empty board, unknown code refused.

## How it was run

Release nexus-settings and nexus-develop from this commit; P2P-AI gateway built from P2P-AI-Gateways/Go working tree on top of P2P-AI b9478a1d (settings_shares.go not yet committed there) with GATEWAY_SETTINGS_SHARES=open and keys on loopback ports; random admin key per run.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

go build -o /tmp/gw ./cmd/gateway (in P2P-AI-Gateways/Go); cargo build --release --bin nexus-settings --bin nexus-develop; scripts/real/settings_share_e2e.sh /tmp/gw claude-rust/target/release/nexus-settings claude-rust/target/release/nexus-develop

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/settings_share_e2e.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_053048Z_settings-share-e2e_e9565f4`
