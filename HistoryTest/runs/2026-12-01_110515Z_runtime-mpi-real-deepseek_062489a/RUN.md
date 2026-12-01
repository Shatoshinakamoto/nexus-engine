# 2026-12-01_110515Z_runtime-mpi-real-deepseek_062489a — Mid-prompt injection on real DeepSeek-V2-Lite-Chat (MPI-2), with the DeepSeek-V2 chat format

- **Date (UTC) / duration:** 2026-12-01T11:05:15Z / 143.4 s
- **Requested by / task or thread:** Mid-prompt injection thread, MPI-2
- **Commit / branch / PR:** 062489a2fba1be040812ec2b3aaa006e570682ce / claude/project-thread-i2euww
- **Area / components under test:** runtime-mpi-real-deepseek (integration test)
- **Machine:** cloud container

## What was tested and why

Re-run after the fix for the failure in 2026-12-01_105358Z_runtime-mpi-real-deepseek_4488bba (no user-turn injection: DeepSeek-V2 chats were rendered by the free-text fallback). While DeepSeek-V2-Lite-Chat counts, a user turn ('Stop counting now. Reply with only the word DONE.') is injected with the model's own chat format; the injected continuation must equal a session whose prompt already held the same tokens, and the model should answer DONE.

## How it was run

GGUF Q4_0 loaded directly (zero-copy): second-state/DeepSeek-V2-Lite-Chat-GGUF DeepSeek-V2-Lite-Chat-Q4_0.gguf, pinned in scripts/real/models.lock.json (SHA-256 checked; weights not stored). 4 vCPU, 15 GiB RAM, release build.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1, failed 0, skipped 0 (tests); exit code 0; duration 143.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `062489a2fba1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_110515Z_runtime-mpi-real-deepseek_062489a`
