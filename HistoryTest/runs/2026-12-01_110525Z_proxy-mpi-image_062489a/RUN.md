# 2026-12-01_110525Z_proxy-mpi-image_062489a — Proxy inject route carries pictures (MPI-3 over HTTP)

- **Date (UTC) / duration:** 2026-12-01T11:05:25Z / 1.6 s
- **Requested by / task or thread:** Mid-prompt injection thread, MPI-3
- **Commit / branch / PR:** 062489a2fba1be040812ec2b3aaa006e570682ce / claude/project-thread-i2euww
- **Area / components under test:** proxy-mpi-image (unit test)
- **Machine:** cloud container

## What was tested and why

nexus-proxy inject tests: restart mode puts an injected picture on the re-prompted Ollama user turn (images field); more than one picture or a picture with as=text is refused with 400; native relay unchanged.

## How it was run

cargo test -p nexus-proxy inject

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 1.6 s.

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

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_110525Z_proxy-mpi-image_062489a`
