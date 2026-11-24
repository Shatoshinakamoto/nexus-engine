# 2026-11-24_034620Z_claude-rust_582c3d0-2 — claude-rust core crate unit tests (130 tests) after the fix of two racing tests, run 1 of 3

- **Date (UTC) / duration:** 2026-11-24T03:46:20Z / 3.5 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, racing unit tests fixed
- **Commit / branch / PR:** 582c3d0f6ede7b0a1be0c5072469e1fefd00dd37 / claude/project-thread-4nhwej
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

Every unit test of the core crate. This is the rerun of 2026-11-24_033700Z_claude-rust_14fc234, which failed 129 of 130: spawn::tests::the_wizards_version_check_passes_no_secrets_and_is_bounded wrote a shell script and ran it at once, and when a test on another thread started a program in between, that program inherited the writable handle for an instant, so running the script failed with 'Text file busy' and the version check answered 'could not be run'. Test scripts are now created by a separate cp process (fsutil::test_script). spawn::tests::checks_ports_and_versions, which failed once in a development run for a similar reason (it closed a listener and expected the port to stay free while other tests bind ports), now keeps its port bound. Test code only; the app is unchanged. Recorded three times in a row because the faults were occasional.

## How it was run

cargo test -p claude-rust-core --lib in claude-rust (tests run on several threads, the default).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 130, failed 0, skipped 0 (tests); exit code 0; duration 3.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `582c3d0f6ede` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_034620Z_claude-rust_582c3d0-2`
