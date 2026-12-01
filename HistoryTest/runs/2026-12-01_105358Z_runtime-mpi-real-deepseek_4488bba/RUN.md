# 2026-12-01_105358Z_runtime-mpi-real-deepseek_4488bba — Mid-prompt injection on real DeepSeek-V2-Lite-Chat (MPI-2)

- **Date (UTC) / duration:** 2026-12-01T10:53:58Z / 2.9 s
- **Requested by / task or thread:** Mid-prompt injection thread, MPI-2
- **Commit / branch / PR:** 4488bba6753511f35709cf651cd23eb4b3483ede / claude/project-thread-i2euww
- **Area / components under test:** runtime-mpi-real-deepseek (integration test)
- **Machine:** cloud container

## What was tested and why

MPI-2 on a real DeepSeek-V2 model (MLA attention + 64 routed / 2 shared experts): while DeepSeek-V2-Lite-Chat counts, a user turn ('Stop counting now. Reply with only the word DONE.') is injected with the model's own chat template; the injected continuation must equal a session whose prompt already held the same tokens, token for token, and the model should answer DONE. Typed marker text must not become control tokens.

## How it was run

GGUF Q4_0 loaded directly (zero-copy, no conversion): second-state/DeepSeek-V2-Lite-Chat-GGUF DeepSeek-V2-Lite-Chat-Q4_0.gguf, pinned in scripts/real/models.lock.json (SHA-256 checked by fetch_models.py; weights not stored). 4 vCPU, 15 GiB RAM, release build.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 0, failed 1, skipped 0 (tests); exit code 101; duration 2.9 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `4488bba67535` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_105358Z_runtime-mpi-real-deepseek_4488bba`
