# 2026-12-01_071242Z_swarm_b25a362 — SWM-3 fuzz_swarm_advert: envelopes, adverts, advert book, 300 s libFuzzer

- **Date (UTC) / duration:** 2026-12-01T07:12:42Z / 302.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b25a36217a73612ff00e6bc312f8bf10d221d944 / not recorded
- **Area / components under test:** swarm (scan test)
- **Machine:** cloud container

## What was tested and why

Every advert byte untrusted: open/verify/accept/canonical answer or refuse, never panic

## How it was run

cargo +nightly fuzz run fuzz_swarm_advert on a scratch copy of the 7 seeds, 300 s, 1 job

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 302.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd fuzz && cargo +nightly fuzz run fuzz_swarm_advert -- -max_total_time=300

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_071242Z_swarm_b25a362`
