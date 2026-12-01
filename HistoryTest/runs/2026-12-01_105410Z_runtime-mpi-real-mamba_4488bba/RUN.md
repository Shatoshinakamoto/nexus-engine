# 2026-12-01_105410Z_runtime-mpi-real-mamba_4488bba — Mid-prompt injection on a real pure Mamba model (MPI-2)

- **Date (UTC) / duration:** 2026-12-01T10:54:10Z / 2.8 s
- **Requested by / task or thread:** Mid-prompt injection thread, MPI-2
- **Commit / branch / PR:** 4488bba6753511f35709cf651cd23eb4b3483ede / claude/project-thread-i2euww
- **Area / components under test:** runtime-mpi-real-mamba (integration test)
- **Machine:** cloud container

## What was tested and why

MPI-2 on a real pure Mamba (Mamba-1 selective SSM, no attention) model: raw text injected after 6 generated tokens must continue token for token like a session whose prompt already held the same tokens. mamba-130m is a base model, so only equality is asserted and the text is printed.

## How it was run

state-spaces/mamba-130m-hf safetensors folder loaded directly (no conversion), pinned in scripts/real/models.lock.json; release build.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 2.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `4488bba67535` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_105410Z_runtime-mpi-real-mamba_4488bba`
