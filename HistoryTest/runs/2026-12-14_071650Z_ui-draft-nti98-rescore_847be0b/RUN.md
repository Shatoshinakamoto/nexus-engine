# 2026-12-14_071650Z_ui-draft-nti98-rescore_847be0b — NTI-98 fixed layout score: rescoring the recorded NTI-67 answers

- **Date (UTC) / duration:** 2026-12-14T07:16:50Z / 14.4 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 847be0bb931d36234a9b1af516af0f771e42f9b9 (plus uncommitted changes) / not recorded
- **Area / components under test:** ui-draft-nti98-rescore (eval test)
- **Machine:** cloud container

## What was tested and why

The NTI-67 layout score was uninformative (an empty page scored 0.93). New ink-map layout score (Dice overlap of non-background cells). Re-scores the 5 recorded Qwen3-VL-2B answers and both baselines; no model is called.

## How it was run

scripts/research/nti67_screenshot_to_code.py --rescore RECORDED_RUN --out DIR (renders with Chromium, JavaScript off)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 14.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

NODE_PATH=/opt/node-tools/node_modules python3 -I scripts/research/nti67_screenshot_to_code.py --rescore HistoryTest/runs/2026-12-12_222134Z_nti67-screenshot-ui_e72935b/artifacts/run2 --out OUT --model-name recorded

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/scores.json`: other evidence
- `artifacts/summary.txt`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-14_071650Z_ui-draft-nti98-rescore_847be0b`
