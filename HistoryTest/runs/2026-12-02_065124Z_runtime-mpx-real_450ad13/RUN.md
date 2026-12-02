# 2026-12-02_065124Z_runtime-mpx-real_450ad13 — MPX-1/3 on real models: follow-up after the answer, context updates

- **Date (UTC) / duration:** 2026-12-02T06:51:24Z / 29.7 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 450ad1339f0cfe388d091ae7b218d25e685690d9 / not recorded
- **Area / components under test:** runtime-mpx-real (e2e test)
- **Machine:** cloud container

## What was tested and why

Real Qwen 2.5 0.5B Q8_0, Granite 4.0 H 350M Q8_0, Gemma 3 270M Q8_0 (GGUF, loaded natively): a follow-up queued with after_answer is attached when the answer ends on its stop token and equals the two-turn prompt token for token; context updates (framed turn + carried partial answer + fresh budget) mid-list.

## How it was run

cargo test --release --test mpx_real with NEXUS_REAL_INJECT_MODELS (model paths, fetched with scripts/real/fetch_models.py)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 29.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `450ad1339f0c` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_065124Z_runtime-mpx-real_450ad13`
