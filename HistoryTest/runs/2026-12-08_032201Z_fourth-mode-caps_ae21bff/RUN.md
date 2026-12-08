# 2026-12-08_032201Z_fourth-mode-caps_ae21bff — Fourth mode CAP evidence: all TEST_FILES (Domain VI live mesh + remaining mesh ids)

- **Date (UTC) / duration:** 2026-12-08T03:22:01Z / 458.7 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** ae21bff29882654e1e50a5a166d78366ef44be38 (plus uncommitted changes) / not recorded
- **Area / components under test:** fourth-mode-caps (integration test)
- **Machine:** cloud container

## What was tested and why

Every test file in scripts/fourth_mode_cap_evidence.py TEST_FILES (18 files), one run, so CAP ticks are backed by archived passing tests.

## How it was run

cargo test per test file, --test-threads=1, nexus-store contracts with --features sqlite-nx

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 515, failed 0, skipped 0 (tests); exit code 0; duration 458.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `ae21bff29882` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-08_032201Z_fourth-mode-caps_ae21bff`
