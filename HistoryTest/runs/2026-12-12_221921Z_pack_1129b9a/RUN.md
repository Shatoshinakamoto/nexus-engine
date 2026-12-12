# 2026-12-12_221921Z_pack_1129b9a — NTI-74 tests: nexus-codescan, nexus-embodb (code graph after the move), claude-rust core lib + parity + window-vs-CLI pa

- **Date (UTC) / duration:** 2026-12-12T22:19:21Z / 167.1 s
- **Requested by / task or thread:** NTI-74 thread
- **Commit / branch / PR:** 1129b9a7f402111a757b21490c9e89e73f5300d5 / not recorded
- **Area / components under test:** pack (unit test)
- **Machine:** cloud container

## What was tested and why

The scanner move keeps the code graph working; signature_pieces unit tests and fuzz; workspace.pack bridge test; window pack == nexus pack bytes (md/xml, whole/signatures) on crates/nexus-codescan and a planted-secret folder; parity 13/13; UI tests

## How it was run

cargo test -p nexus-codescan; cargo test -p nexus-embodb; (claude-rust) cargo test -p claude-rust-core --lib, --test parity, --test nti74_pack_window; claude-ui npm run typecheck && npm test

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 482, failed 0, skipped 0 (tests); exit code 0; duration 167.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1129b9a7f402` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_221921Z_pack_1129b9a`
