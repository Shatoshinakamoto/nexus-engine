# 2026-12-22_124433Z_bench_d1ccc43 — nexus-bench crate tests with the hardware export (NBS-55)

- **Date (UTC) / duration:** 2026-12-22T12:44:33Z / 9.7 s
- **Requested by / task or thread:** thread: Plan decentralized network benchmark scoring and universal score
- **Commit / branch / PR:** d1ccc4335c840ff7453aefd9d155da08e72b047f / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

All tests of crates/nexus-bench after adding hardware.rs (scores per model and hardware class, nexus-bench-hardware-v1). New: 10 unit tests in hardware.rs (one voice per key and the newest run decides; the middle host and of two the worse, also for an error metric; stale, future-dated, not-a-date, other-version and unknown-benchmark results; small runs; admitted keys and host cards incl. an expired card and a card that hides the newest run; classes, speed and memory; the class cap; input order; bad rules; 40 refusals of the strict reader) and 2 integration tests that pin the committed example file to the reader byte for byte.

## How it was run

cargo test --locked -p nexus-bench on the cloud container (CPU only, no network, no GPU). Throwaway Ed25519 test seeds.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 119, failed 0, skipped 0 (tests); exit code 0; duration 9.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test --locked -p nexus-bench

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_124433Z_bench_d1ccc43`
