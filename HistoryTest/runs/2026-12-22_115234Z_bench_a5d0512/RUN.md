# 2026-12-22_115234Z_bench_a5d0512 — nexus-bench: local verdicts and reputation tally (NBS-33)

- **Date (UTC) / duration:** 2026-12-22T11:52:34Z / 3.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** a5d0512806f3139c91fdbe6f8f09dc9aeed3dd32 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

Crate tests with the new tally module: unchecked, confirmed inside the tolerance, disputed with one objector, tiebreak deciding both ways with the strike on the losing side, two-against-one left disputed, eleven kinds of votes that must not count (self-check, submitter, claim signed for another key, key not admitted, no verification asked, unknown job, re-run before the claim, other items, other version, ticket for another result, second vote of one key), and the same answer for any record order.

## How it was run

cargo test --locked -p nexus-bench; clippy -D warnings on all targets ran clean before

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 104, failed 0, skipped 0 (tests); exit code 0; duration 3.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `a5d0512806f3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_115234Z_bench_a5d0512`
