# 2026-12-07_231548Z_runtime-auto_eb32c5b — RTM-16 nexus-fit --auto: unit tests + A/B vs defaults on 3 models

- **Date (UTC) / duration:** 2026-12-07T23:15:48Z / not recorded
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** eb32c5b50ec3a97fa089d58c5d2064f71cf8b1d9 / not recorded
- **Area / components under test:** runtime-auto (bench test)
- **Machine:** cloud container

## What was tested and why

auto_plan.rs rules and nexus-fit --auto; decode speed and output equality vs engine defaults

## How it was run

cargo test --release -p nexus-runtime --lib auto_plan; python3 -I tests/real/runtime/auto_ab.py target/release <qwen2.5-0.5b q8_0, SmolLM2-135M q8_0, Qwen3.5-0.8B q8_0> (3 interleaved reps x 64 tokens, 4 vCPU)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Unit 5/5. First rule set (prompt-lookup drafting whenever speed>=0.5) was 0.94-0.97x: drafting does not pay on this compute-bound VM. Final rules gate drafting on measured efficiency eta>=0.65 (cloud 0.54, PC 0.71-0.75); without cards Auto set threads 4 + kernel rows: 1.20x / 0.99x / 1.13x, same tokens in every run. Cloud runs vary +-25%, so the gain is indicative; PC check listed.

passed 6, failed 0, skipped not counted.

## Failures and analysis

first rule set slower (fixed by the eta gate)

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `eb32c5b50ec3` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/auto_unit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/auto_ab_final.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_231548Z_runtime-auto_eb32c5b`
