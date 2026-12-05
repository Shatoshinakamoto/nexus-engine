# 2026-12-05_202755Z_runtime-mpx-params-real_e6545e3 — MPX-9 live parameter updates on Qwen 2.5 0.5B Instruct Q4_K_M

- **Date (UTC) / duration:** 2026-12-05T20:27:55Z / 25.6 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** e6545e3f3b5f182cb2a9f69fcd7cfaf6ea50ffa4 / not recorded
- **Area / components under test:** runtime-mpx-params-real (eval test)
- **Machine:** cloud container

## What was tested and why

Real-model check of live parameter updates: stop string added mid-answer, warm switch equality, -100 logit bias

## How it was run

NEXUS_REAL_PARAMS_MODEL exported to the cloud copy of qwen2.5-0.5b-instruct-q4_k_m.gguf (pinned in scripts/real/fetch_models.py lock)

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 25.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `e6545e3f3b5f` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_202755Z_runtime-mpx-params-real_e6545e3`
