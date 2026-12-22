# 2026-12-22_125827Z_share_a9c3d75 — Fit grades and full search on a real runtime with a real model header (CSH-44, CSH-45)

- **Date (UTC) / duration:** 2026-12-22T12:58:27Z / 9.1 s
- **Requested by / task or thread:** Thread: Plan decentralized community sharing hub
- **Commit / branch / PR:** a9c3d75ed7085b9f7b56a22e3db9a68a03bbe932 / main
- **Area / components under test:** share (integration test)
- **Machine:** cloud container

## What was tested and why

The real nexus-runtime and nexus-share programs of this commit, end to end over HTTP: a signed LoRA listing graded against installed models (exact, same weights, family, unknown, incompatible), the refusals, the one-job hashing lock when the app leaves in the middle of a job, the wider search filters with fits=mine, and the first 16 MiB of a real Qwen2.5-0.5B-Instruct Q4_K_M GGUF as an installed model (family qwen2, hidden size 896).

## How it was run

scripts/real/csh_fit_check.sh with the debug builds, port 18437 on loopback, a temporary settings folder, no network, no GPU. The model header file is real downloaded data cut to 16 MiB (headers only are read); its name and size are in environment.md, the file itself is not stored.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Each ok line of the log is one check that passed; the script stops at the first FAIL. Expected 50 ok lines with the real header.

passed 50, failed 0, skipped 0 (packages); exit code 0; duration 9.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash scripts/real/csh_fit_check.sh target/debug/nexus-runtime target/debug/nexus-share REAL.gguf 896 (docs/commands/csh-fit-check.md)

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_125827Z_share_a9c3d75`
