# 2026-12-05_201648Z_licence_a6f8a7c — LIC-6 live: runtime loader licence gate on a real GGUF (7 scenarios)

- **Date (UTC) / duration:** 2026-12-05T20:16:48Z / 7.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a6f8a7ce005f6e71931ef023573b5d9e177a31d7 / not recorded
- **Area / components under test:** licence (e2e test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime serve with/without NEXUS_LICENCE_ACCEPTED and NEXUS_LICENCE_ALLOW_UNKNOWN, models folder holding stories15M-q4_0.gguf (ggml-org/models, sha256 66967fbe...1739) and a varying README card; POST /api/generate

## How it was run

/tmp/licgate/run.sh BIN (script copied to artifacts)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 7.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a6f8a7ce005f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/run.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_201648Z_licence_a6f8a7c`
