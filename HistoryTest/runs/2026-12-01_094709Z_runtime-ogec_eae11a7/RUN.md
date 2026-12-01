# 2026-12-01_094709Z_runtime-ogec_eae11a7 — OGEC-6b native TTS speed-up: same measurement as OGEC-6 with cross-attention K/V cached once per request

- **Date (UTC) / duration:** 2026-12-01T09:47:09Z / 547.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** eae11a749efde25b85b095242ba37b117df42268 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-ogec (eval test)
- **Machine:** cloud container

## What was tested and why

Same command, seed, sentences and plans as run 2026-12-01_035954Z_runtime-ogec_b7a33ae, after OGEC-6b (FastDecoder). Output must be unchanged (unit test shows bit-identical codes to candle generate); timings compared.

## How it was run

release build, 4 vCPU cloud container, CPU only, nothing else running

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 547.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `eae11a749efd` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `logs/stdout.jsonl`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/stdout.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_094709Z_runtime-ogec_eae11a7`
