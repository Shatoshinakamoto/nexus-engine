# 2026-12-01_104002Z_runtime-cube_480e787 — RCR-5 part 3: nexus_adapter on Ollama routes, MLA merge cache, full runtime suite

- **Date (UTC) / duration:** 2026-12-01T10:40:02Z / 400.6 s
- **Requested by / task or thread:** Claude
- **Commit / branch / PR:** 480e78791ff2d1ed6e54024a7e0fecea733e5a28 (plus uncommitted changes) / claude/project-thread-60hfpv
- **Area / components under test:** runtime-cube (integration test)
- **Machine:** cloud container

## What was tested and why

Full nexus-runtime test suite after RCR-5 part 3: nexus_adapter on /api/chat and /api/generate (streamed and not), per-adapter cache of merged MLA kv_b_proj matrices keyed by .nxu digest.

## How it was run

cargo test --release -p nexus-runtime on a 4 vCPU cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1035, failed 0, skipped 6 (tests); exit code 0; duration 400.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `480e78791ff2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_104002Z_runtime-cube_480e787`
