# 2026-12-01_023030Z_runtime-mpi-families_e8cca59 — Mid-prompt injection equals a longer prompt for every native family, with the Neuro-Synaptic gate off and on

- **Date (UTC) / duration:** 2026-12-01T02:30:30Z / 2.2 s
- **Requested by / task or thread:** MPI-2/MPI-6
- **Commit / branch / PR:** e8cca591d34fa6c5f6e561e4e2383fd639418437 / claude/project-thread-i2euww
- **Area / components under test:** runtime-mpi-families (integration test)
- **Machine:** cloud container

## What was tested and why

MPI-2: dense, packed MoE GGUF, MoE safetensors, DeepSeek-V2 and V3 (MLA+MoE), Mamba, hybrid, plus direct GGUF / safetensors loads: tokens injected after 3 steps continue exactly like a prompt that already held them. MPI-6: same with the activation gate at sffn=0.6 and keep=0.5, run token by token (NEXUS_BATCHED_FORWARD=0).

## How it was run

Synthetic deterministic fixtures from nexus-ollama, Q8_0 compile, greedy decoding, 9 tokens compared after the injection. Gate counters reset before each gated run and checked.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 2.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-runtime --test mpi_inject_families -- --nocapture

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_023030Z_runtime-mpi-families_e8cca59`
