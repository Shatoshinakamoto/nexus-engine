# 2026-12-01_073523Z_swarm_d009259 — SWM-4 fuzz_swarm_manifest: manifest decode + have-maps, 300 s libFuzzer

- **Date (UTC) / duration:** 2026-12-01T07:35:23Z / 302.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d0092590fd61f030331d0f6667ddc6c8fdf999d6 (plus uncommitted changes) / not recorded
- **Area / components under test:** swarm (scan test)
- **Machine:** cloud container

## What was tested and why

Every manifest/have-map byte untrusted: decode answers or refuses, never panics; decoded manifests re-encode exactly and tile every file; have-maps round-trip

## How it was run

cargo +nightly fuzz run fuzz_swarm_manifest on a scratch copy of the 7 seeds, 300 s, 1 job

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 302.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd fuzz && cargo +nightly fuzz run fuzz_swarm_manifest -- -max_total_time=300

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_073523Z_swarm_d009259`
