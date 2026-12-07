# 2026-12-07_205614Z_claude-ui_3967d2c — UNX-DET-09 / UNX-API-13 desktop halves and UNX-QA-01 digests

- **Date (UTC) / duration:** 2026-12-07T20:56:14Z / 17.7 s
- **Requested by / task or thread:** thread Finish universal .nxm and NXLLM plan
- **Commit / branch / PR:** 3967d2cf1511e7d0dcfcbba5dc2977b6e0028004 / not recorded
- **Area / components under test:** claude-ui (unit test)
- **Machine:** cloud container

## What was tested and why

Desktop Model Card 'Why these tags' (UNX-DET-09), schema-built generation settings form (UNX-API-13), parity fixtures with the new generationSchemaGet call, and the QA-01 corpus verifier now requiring per-file sha256.

## How it was run

claude-ui typecheck, i18n check, node test suite (incl. generation-form.test.ts and model-card-adapter.test.ts against the real registry and a real captured explain answer), parity --check, verify-qa01-corpus.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 362, failed 0, skipped 1 (tests); exit code 0; duration 17.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3967d2cf1511` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_205614Z_claude-ui_3967d2c`
