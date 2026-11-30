# 2026-11-30_212000Z_local-models-pc_c62c57c — Owner's PC: PR 358 fixes hold (gemma3:12b, ministral-3:14b, gpt-oss:20b)

- **Date (UTC) / duration:** 2026-11-30T21:20:00Z / not recorded
- **Requested by / task or thread:** Replace mock features with real ones
- **Commit / branch / PR:** c62c57c9 / not recorded
- **Area / components under test:** local-models-pc (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

Re-check of the PR 358 fixes on the owner's own files: LM head shorter than the vocabulary (Ollama gemma3:12b), read-back verification (ministral-3:14b had failed a digest check), Harmony stop for Ollama gpt-oss:20b.

## How it was run

live_local_models.py with --convert/--name for the three Ollama blobs, q8_0 nxm-v2 convert job then one chat each in nexus-runtime, --tmp A:\nexus-tests\out6; server stderr captured by a temporary copy of the harness. Raw lines on the PC at A:\nexus-tests\run6-stdout.txt; results/pc-report.md is the summary sent back.

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

9 checks, 0 failed. gemma3:12b converted 510.6 s, chat 30.4 s, 'Paris'. ministral-3:14b 555.1 s / 32.0 s ' Paris.'. gpt-oss:20b 946.6 s / 51.5 s 'Paris', stops after the answer. No read-back failure and no retry in the server log.

passed 9, failed 0, skipped not counted.

## Failures and analysis

none. The retry path itself was not exercised (no bad write occurred).

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `c62c57c9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/pc-report.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_212000Z_local-models-pc_c62c57c`
