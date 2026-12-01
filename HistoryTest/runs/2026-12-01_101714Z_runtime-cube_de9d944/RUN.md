# 2026-12-01_101714Z_runtime-cube_de9d944 — RCR-3 part 1: batched MoE and model variants, full runtime suite

- **Date (UTC) / duration:** 2026-12-01T10:17:14Z / 266.1 s
- **Requested by / task or thread:** Claude
- **Commit / branch / PR:** de9d9445b928398eeafd37a9ac27f14f879a5db6 (plus uncommitted changes) / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime test suite after RCR-3 part 1 (expert-major batched MoE, batched Gemma/Phi/Granite variants, NNS gate honoured on batched prefill), including the new tests/cube_moe_batch.rs.

## How it was run

cargo test --release -p nexus-runtime on a 4 vCPU cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1017, failed 0, skipped 6 (tests); exit code 0; duration 266.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `de9d9445b928` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_101714Z_runtime-cube_de9d944`
