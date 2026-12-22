# 2026-12-22_142427Z_bench_87f2796 — Benchmark scripts write the same bytes on Windows and Linux: unit tests

- **Date (UTC) / duration:** 2026-12-22T14:24:27Z / 3.6 s
- **Requested by / task or thread:** Plan decentralized network benchmark scoring and universal score
- **Commit / branch / PR:** 87f27965e23042d68b8033306024a608f086f090 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

The PC run found another SHA-256 for the same GSM8K question set on Windows. The new tests run the benchmark scripts with Python's Windows defaults for text files (CRLF, code page 1252) and compare the bytes; a second kind of test refuses a benchmark script that writes a text file without naming the line end. The older unit tests of the adapters, the judge driver and the LiveCodeBench harness run as well.

## How it was run

Python 3.11 (the version of the CI job), standard library only, no network and no model. Endpoint and nexus-bench are replaced by stand-ins.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 55, failed 0, skipped 0 (tests); exit code 0; duration 3.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3.11 -I -m unittest discover -s tests -p test_bench_line_endings.py; the same with -s scripts/bench and -s scripts/lcb

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_142427Z_bench_87f2796`
