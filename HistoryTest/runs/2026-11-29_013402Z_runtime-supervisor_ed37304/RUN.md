# 2026-11-29_013402Z_runtime-supervisor_ed37304 — nexus-runtime full suite with supervisor isolation and the pid-safe orphan sweep

- **Date (UTC) / duration:** 2026-11-29T01:34:02Z / 34.3 s
- **Requested by / task or thread:** thread: close remaining cloud-only gaps
- **Commit / branch / PR:** ed37304f68426c0e66652f8e3e9a99e63aca94e2 / claude/project-thread-3bcjl8
- **Area / components under test:** runtime-supervisor (integration test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime suite after wiring the supervisor isolation profile and an identity-checked orphan sweep into the server (UNX-RUN-02). The serving_supervisor tests start real helper processes, read NoNewPrivs and Seccomp back from /proc, leave a real orphan from a leaked supervisor for the next run to kill, and check a real bystander process named by forged records survives.

## How it was run

cargo test -p nexus-runtime in the Linux x86_64 cloud container, debug profile, no real models.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 703, failed 0, skipped 6 (tests); exit code 0; duration 34.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ed37304f6842` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_013402Z_runtime-supervisor_ed37304`
