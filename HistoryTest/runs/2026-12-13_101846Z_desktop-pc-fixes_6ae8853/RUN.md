# 2026-12-13_101846Z_desktop-pc-fixes_6ae8853 — NTI-PC-7 fixes: pack Save as (workspace.pack save), plain teach refusals, Markdown teach in the runtime

- **Date (UTC) / duration:** 2026-12-13T10:18:46Z / 42.6 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 6ae8853df43284c48838aa7a943af1612688991c (plus uncommitted changes) / not recorded
- **Area / components under test:** desktop-pc-fixes (unit test)
- **Machine:** cloud container

## What was tested and why

claude-rust-core lib (incl. workspace_pack save + pack_file_stems + teach refusal words), claude-rust app clippy (GTK save dialog, download notice), nexus-runtime doc_convert/catdb lib tests and tests/nti1_html_json.rs (new Markdown teach test)

## How it was run

cargo test -p claude-rust-core --lib; cargo clippy -p claude-rust --bins; cargo test -p nexus-runtime --lib -- doc_convert catdb; cargo test -p nexus-runtime --test nti1_html_json

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 608, failed 0, skipped 5 (tests); exit code 0; duration 42.6 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

see command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_101846Z_desktop-pc-fixes_6ae8853`
