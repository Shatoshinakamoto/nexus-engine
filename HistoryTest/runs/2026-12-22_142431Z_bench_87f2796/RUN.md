# 2026-12-22_142431Z_bench_87f2796 — Line-end fault: the new tests find it in the old scripts, and the real GSM8K set gets one digest

- **Date (UTC) / duration:** 2026-12-22T14:24:31Z / 1.6 s
- **Requested by / task or thread:** Plan decentralized network benchmark scoring and universal score
- **Commit / branch / PR:** 87f27965e23042d68b8033306024a608f086f090 (plus uncommitted changes) / not recorded
- **Area / components under test:** bench (integration test)
- **Machine:** cloud container

## What was tested and why

Two things: do the new tests fail on the scripts as they were (commit 16f2ba660), and does the real GSM8K question set get the same SHA-256 with Linux and with Windows defaults. The digests of the old scripts must be the two that were seen on the two computers (65ec5cf4 and eb03d298).

## How it was run

projects/input/line-end-proof.sh with the pinned GSM8K source file (SHA-256 3730d312, fetched with nbs_adapters.py fetch) and a debug nexus-bench built from commit 9d09f01df (pack build is unchanged there). Windows is imitated by its text-file defaults; no Windows computer was used.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0; exit code 0; duration 1.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/bench/nbs_adapters.py fetch gsm8k --out-dir SRC, then bash line-end-proof.sh . 16f2ba660 SRC target/debug/nexus-bench

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/line-end-proof.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_142431Z_bench_87f2796`
