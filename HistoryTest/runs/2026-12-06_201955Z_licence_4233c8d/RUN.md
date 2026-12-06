# 2026-12-06_201955Z_licence_4233c8d — LIC-10b live: runtime honours nexus_licence_pool on a real GGUF (8 checks)

- **Date (UTC) / duration:** 2026-12-06T20:19:55Z / 1.2 s
- **Requested by / task or thread:** licence routing thread (LIC-10b)
- **Commit / branch / PR:** 4233c8d5464ebfb6e1bcee0f4c7345981387873b / not recorded
- **Area / components under test:** licence (e2e test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime serve --profile p2p-ai with stories15M-q4_0.gguf (ggml-org/models, sha256 66967fbece6dbe97886593fdbb73589584927e29119ec31f08090732d1861739): handshake lists licence_pool_v1; plain generate answers; a pool on a direct GGUF is refused (no optional parts) on /api/generate, /api/chat and /v1/chat/completions; malformed pools refused

## How it was run

/tmp/lic10b/run.sh BIN (script copied to artifacts); token from /dev/urandom in a 0600 temp file, never printed

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 8, failed 0, skipped not counted; exit code 0; duration 1.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4233c8d5464e` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/run.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_201955Z_licence_4233c8d`
