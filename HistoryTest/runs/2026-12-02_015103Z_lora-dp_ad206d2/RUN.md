# 2026-12-02_015103Z_lora-dp_ad206d2 — LoRA DP after merging main (NRT-5)

- **Date (UTC) / duration:** 2026-12-02T01:51:03Z / 265.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ad206d2 / claude/project-thread-ys5ujq
- **Area / components under test:** lora-dp (integration test)
- **Machine:** cloud container

## What was tested and why

lora_dp, desktop_routes, lora_native, nexus-runtime lib and bins, claude-ui unit suite

## How it was run

cargo test --release; npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 237, failed 0, skipped 0 (tests); exit code 0; duration 265.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ad206d2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_015103Z_lora-dp_ad206d2`
