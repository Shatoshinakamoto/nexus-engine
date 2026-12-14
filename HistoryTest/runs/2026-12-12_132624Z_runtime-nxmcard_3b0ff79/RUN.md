# 2026-12-12_132624Z_runtime-nxmcard_3b0ff79 — RTM-4 .nxm embedded model card

- **Date (UTC) / duration:** 2026-12-12T13:26:24Z / 8.9 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 3b0ff79b72a0cdd460a39fb87fd59d2000ac0250 / not recorded
- **Area / components under test:** runtime-nxmcard (integration test)
- **Machine:** cloud container

## What was tested and why

fit model card embedded in .nxm SEG 0: round trip, fit facts, whole-file verify, signed + edited card, refusals; nexus-compile-nxm tests unchanged

## How it was run

cargo test rtm4_nxm_model_card, nxm_compile_integration, fit_route_http, rtm2_fit_facts_formats

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 10, failed 0, skipped 0 (tests); exit code 0; duration 8.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `3b0ff79b72a0` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_132624Z_runtime-nxmcard_3b0ff79`
