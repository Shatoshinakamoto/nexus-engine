# 2026-12-07_223344Z_fourth-mode-caps_debe048 — Fourth mode Domains IX-X contract tests (typed output, traps, provenance, CAP-542/548, extended profiles)

- **Date (UTC) / duration:** 2026-12-07T22:33:44Z / 71.1 s
- **Requested by / task or thread:** Claude (thread: Build fourth-mode typed output and provenance)
- **Commit / branch / PR:** debe0482efa3f1cc80d604134632e050ec3f09e1 / not recorded
- **Area / components under test:** fourth-mode-caps (unit test)
- **Machine:** cloud container

## What was tested and why

FM-V contract tests for fourth mode Domains IX and X: 59 runtime tests (compute traps, COPY_SPAN, proof receipts, provenance ledgers, custom trap + verification oracle HTTP routes, binary frame / pre-exec gate / lineage / canary / telemetry profiles), airlock CAP-381 invisible-control stripping, proxy CAP-363 EC-05 provenance.

## How it was run

cargo test (debug, no debuginfo) of three test targets, single-threaded, in the cloud container.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 65, failed 0, skipped 0 (tests); exit code 0; duration 71.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

CARGO_PROFILE_TEST_DEBUG=0 cargo test -p nexus-runtime --test fourth_mode_ix_x_contracts -- --test-threads=1 && cargo test -p nexus-airlock --test fourth_mode_cap_contracts -- --test-threads=1 && cargo test -p nexus-proxy --test fourth_mode_cap_contracts -- --test-threads=1

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_223344Z_fourth-mode-caps_debe048`
