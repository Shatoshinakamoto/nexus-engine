# 2026-11-29_012430Z_runtime_9a86c10 — nexus-runtime full suite with the training-output consent link

- **Date (UTC) / duration:** 2026-11-29T01:24:30Z / 63.2 s
- **Requested by / task or thread:** thread: close remaining cloud-only gaps
- **Commit / branch / PR:** 9a86c100cdd8f99f9d8658080e3c3c29fb582208 / claude/project-thread-3bcjl8
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime test suite (unit, route and integration tests) after adding training_consent_link.rs: training jobs on a person's voice or likeness are linked to their consent; revocation cancels and quarantines them (UNX-SEC-18).

## How it was run

cargo test -p nexus-runtime in the Linux cloud container, debug profile, no real models installed (live model scripts are not part of this run).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 700, failed 0, skipped 6 (tests); exit code 0; duration 63.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `9a86c100cdd8` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-29_012430Z_runtime_9a86c10`
