# 2026-12-02_012431Z_runtime-vision_213cbdb — Qwen2-VL-2B grounded answers, whole-word checks

- **Date (UTC) / duration:** 2026-12-02T01:24:31Z / 152.2 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-5 Qwen2-VL)
- **Commit / branch / PR:** 213cbdba5ee567319c51eeeecc946d77013cbedf (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime-vision (integration test)
- **Machine:** cloud container

## What was tested and why

NRT-5: rerun of the Qwen2-VL answer test after the previous run's bee check was found to accept 'beetle' as a substring of 'bee'. Now three questions (coco: describe; bee: flower colour; bee: animal) checked by whole words.

## How it was run

ggml-org/Qwen2-VL-2B-Instruct-GGUF Q8_0 + f16 mmproj, greedy, 4 vCPU. Only the answers test runs (the reference match passed in 2026-12-02_011955Z and no runtime code changed).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 152.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `213cbdba5ee5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_012431Z_runtime-vision_213cbdb`
