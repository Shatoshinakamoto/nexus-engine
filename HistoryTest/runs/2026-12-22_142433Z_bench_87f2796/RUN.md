# 2026-12-22_142433Z_bench_87f2796 — All Python tests as the CI job 'E2E suite validation' runs them, with the line-end tests

- **Date (UTC) / duration:** 2026-12-22T14:24:33Z / 51.0 s
- **Requested by / task or thread:** Plan decentralized network benchmark scoring and universal score
- **Commit / branch / PR:** 87f27965e23042d68b8033306024a608f086f090 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (unit test)
- **Machine:** cloud container

## What was tested and why

The whole tests/ folder on the commit with the line-end fix, as CI runs it, before the push.

## How it was run

Python 3.11 virtual environment with research/weight-compiler/requirements.txt. The same job's other steps were run too and passed: compileall of tests/e2e, research/weight-compiler and scripts; run_e2e.py --validate-suite (234 tests, 20 features); test_gguf_reader.py; test_compile_weights.py; mend_conflicts.py --check.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; duration 51.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

.venv/bin/python -m unittest discover -s tests -p 'test_*.py'

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ci-tests.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_142433Z_bench_87f2796`
