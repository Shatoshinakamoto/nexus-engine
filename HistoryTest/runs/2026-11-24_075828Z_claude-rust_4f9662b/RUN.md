# 2026-11-24_075828Z_claude-rust_4f9662b — Signing settings rules of signing.mjs and the refusal paths of package.mjs --sign

- **Date (UTC) / duration:** 2026-11-24T07:58:28Z / 0.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: step N4, code signing
- **Commit / branch / PR:** 4f9662b5f026d998cb886bb0b96e370797988016 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

node:test unit tests of claude-rust/scripts/signing.mjs (accepted Windows and macOS settings; missing, partial, mixed, malformed, linked and stray settings refused), then package.mjs on Linux: --sign refused, a stray NEXUS_SIGN_CERT_SHA1 without --sign refused, --sign with --allow-dirty refused. No real signature: that needs the owner's certificate.

## How it was run

npm --prefix claude-rust test; then three package.mjs calls that must each exit 1 with the expected message before any build.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 6, failed 0, skipped 0 (tests); exit code 0; duration 0.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

npm --prefix claude-rust test && ! node claude-rust/scripts/package.mjs --out /tmp/x --sign

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_075828Z_claude-rust_4f9662b`
