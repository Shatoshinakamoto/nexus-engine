# 2026-11-30_074620Z_runtime_826deb7 — cargo test nexus-runtime + nexus-ollama + claude-rust-core (sweep modes, retrieval settings, MA-36)

- **Date (UTC) / duration:** 2026-11-30T07:46:20Z / 124.8 s
- **Requested by / task or thread:** thread: Add new sweep modes to sliced runtime
- **Commit / branch / PR:** 826deb707d70403b379324ef6484585f150c9690 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Unit and integration tests of the crates changed by sweep modes and configurable retrieval: nexus-runtime (sweep_exec, retrieval_settings, fourth_mode MA-36, server routes), nexus-ollama (manifest retrieval field, rewrite_manifest).

## How it was run

cargo test -p nexus-runtime -p nexus-ollama on the cloud container (Linux x86_64, 4 vCPU), debug profile. A real-model benchmark ran at the same time, so timings are not meaningful.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 897, failed 0, skipped 6 (tests); exit code 0; duration 124.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `826deb707d70` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_074620Z_runtime_826deb7`
