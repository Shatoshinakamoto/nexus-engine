# 2026-11-30_084221Z_nxu-fuzz_7f07cfb — NT-02 fuzz: .nxu reader, verifier and aggregator

- **Date (UTC) / duration:** 2026-11-30T08:42:21Z / 605.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 7f07cfb / claude/project-thread-ys5ujq
- **Area / components under test:** nxu-fuzz (scan test)
- **Machine:** cloud container

## What was tested and why

cargo-fuzz (libFuzzer + ASan, nightly) on fuzz_nxu_file (untrusted .nxu bytes through parse, verify, dense expansion) and fuzz_nxu_signed (signed updates from fuzzer-chosen shapes and values through verify, verified_deltas and the aggregator), 300 s each from the committed corpus

## How it was run

cargo +nightly fuzz run <target> corpus/<target> -O --debug-assertions -s address -- -max_total_time=300

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 605.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7f07cfb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_084221Z_nxu-fuzz_7f07cfb`
