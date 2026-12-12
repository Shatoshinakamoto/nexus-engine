# 2026-12-12_155600Z_roster_4df7426 — NTI-12: agent roster import (283/283) and role picker on the pinned agency-agents copy; full nexus-catdb suite

- **Date (UTC) / duration:** 2026-12-12T15:56:00Z / 62.5 s
- **Requested by / task or thread:** thread: Plan native tools and integrations for NEXUS (NTI-12)
- **Commit / branch / PR:** 4df7426ccc42379833059a49aba9d701874b4464 / not recorded
- **Area / components under test:** roster (integration test)
- **Machine:** cloud container

## What was tested and why

NTI-12 import gate (100% of upstream agent files import) on the real pinned roster third_party/agency-agents (commit dca2ec4, 283 files), persona wrapper on every profile, the injection-phrase flag on the one known profile, and routing regression floors on the 50-task labelled set (top-1 >= 30/50, in-suggestions >= 42/50; measured 32 and 44). The plan's 80% top-1 routing gate is NOT met and is not claimed. The whole nexus-catdb suite runs too because the CLI binary gained the roles sub-commands.

## How it was run

Cloud Linux x86_64, debug profile with CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 exported in the shell, -j 2 under nice while a background study used the other cores. No network, no models.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 73, failed 0, skipped 0 (tests); exit code 0; duration 62.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0; cargo test -p nexus-catdb -j 2

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_155600Z_roster_4df7426`
