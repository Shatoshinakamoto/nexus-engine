# 2026-12-13_102437Z_claude-rust_8a7053b — core lib after PC download findings (offline resume/retry, recount, library folder)

- **Date (UTC) / duration:** 2026-12-13T10:24:37Z / 38.6 s
- **Requested by / task or thread:** claude
- **Commit / branch / PR:** 8a7053be / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core lib tests incl. hub_retry_and_resume_follow_offline_mode, pause_resume_cancel_and_restart_survival (recount), runtime_gets_the_chosen_model_library_folder, nti129_args_and_clean_text (--library)

## How it was run

cargo test -p claude-rust-core --lib

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 589, failed 0, skipped 5 (tests); exit code 0; duration 38.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `8a7053be` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_102437Z_claude-rust_8a7053b`
