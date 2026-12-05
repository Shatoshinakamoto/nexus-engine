# 2026-12-05_201729Z_runtime-embed_8576f21 — all-MiniLM-L6-v2 Q8_0 GGUF on the native encoder vs the F32 Hugging Face reference (quantisation bounds)

- **Date (UTC) / duration:** 2026-12-05T20:17:29Z / 0.9 s
- **Requested by / task or thread:** native runtime thread, NRT-2b
- **Commit / branch / PR:** 8576f2171a217f4305f00e0516e89480071d8bce / not recorded
- **Area / components under test:** runtime-embed (integration test)
- **Machine:** cloud container

## What was tested and why

Same as the F16 run, on the Q8_0 file. Q8_0 weights against an F32 reference cannot meet the F16 bounds (an earlier unarchived try measured worst cosine 0.99963 against the default 0.9999), so this run uses NEXUS_BERT_MIN_COS=0.999 and NEXUS_BERT_MAX_ABS=0.01, stated here before the run.

## How it was run

As the F16 run, with all-MiniLM-L6-v2-Q8_0.gguf and the two bound variables.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 0.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8576f2171a21` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_201729Z_runtime-embed_8576f21`
