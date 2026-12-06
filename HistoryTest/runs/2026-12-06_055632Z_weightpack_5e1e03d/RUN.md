# 2026-12-06_055632Z_weightpack_5e1e03d — nexus-weightpack unit tests (rANS, layout hints, tile codecs, container, corruption)

- **Date (UTC) / duration:** 2026-12-06T05:56:32Z / 0.6 s
- **Requested by / task or thread:** Adopt arena-nexus-engine suggestions and compression
- **Commit / branch / PR:** 5e1e03d125b5c97e6b725ca2c5246485f790ecef (plus uncommitted changes) / not recorded
- **Area / components under test:** weightpack (unit test)
- **Machine:** cloud container

## What was tested and why

Exactness and fail-closed behaviour of the new opt-in NXWP codec: every BF16/F16 word, typed tiles incl. K-quants, container round trip and range reads, byte flips/truncation rejected.

## How it was run

cargo test -p nexus-weightpack --release on 4 vCPU cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 9, failed 0, skipped 0 (tests); exit code 0; duration 0.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `5e1e03d125b5` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_055632Z_weightpack_5e1e03d`
