# 2026-12-26_211640Z_runtime-nxdb-real-cap358_ee57a79 — CAP-358 real-model test again, with models and scratch on one drive

- **Date (UTC) / duration:** 2026-12-26T21:16:40Z / 16.5 s
- **Requested by / task or thread:** Build NXDB and embodied AI databases
- **Commit / branch / PR:** ee57a796b6f732311553b05e4694da3151a3c73a / 603
- **Area / components under test:** runtime-nxdb-real-cap358 (integration test)
- **Machine:** cloud container

## What was tested and why

The one failure of run 2026-12-26_210034Z_runtime-nxdb-real-models_ee57a79: the test could not hard-link the model across two drives (os error 18; its fallback handles only error 17). Setup, not the change under test.

## How it was run

Same build and models, with NEXUS_REAL_MODELS inside target/tmp so the link stays on one drive.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 16.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ee57a796b6f7` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_211640Z_runtime-nxdb-real-cap358_ee57a79`
