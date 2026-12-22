# 2026-12-22_173320Z_claude-rust_1b2d705 — Settings import: what you allow is what is saved

- **Date (UTC) / duration:** 2026-12-22T17:33:20Z / not recorded
- **Requested by / task or thread:** thread Fix false safety claims in NEXUS
- **Commit / branch / PR:** 1b2d705233038fc4d33a81016f9c02f79972bec0 / not recorded
- **Area / components under test:** claude-rust (integration test)
- **Machine:** cloud container

## What was tested and why

The import of a settings file: the list of keys against the encrypted part, project names with spaces and twice in one file, two projects of one name, placeholders of a redacted file, too many keys, an engine state file that cannot be used, a no to the second question, a change by another program while the question is open, and which texts the question masks.

## How it was run

Unit tests of the plan, the bundle and the redactor; the desktop bridge with a stand-in for the native question that changes the board while it is open; the real nexus-settings program with a damaged board file, an unusable port and a key part that cannot be opened.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

claude-rust-core: 715 passed, 0 failed, 19 ignored (they need real programs, models or the network). nexus-redact: 6 passed. Program runs: a damaged board, a wrong key part and a project named twice end with exit code 1 and leave the data folder unchanged; an unusable port leaves out the desktop settings and imports the project.

passed 721, failed 0, skipped 19.

## Failures and analysis

None in the final run.

## Verdict: pass

Follow-up of pull request 550: a second review found cases where the saved change was not the one in the question.

## How to reproduce

cd claude-rust && RUST_MIN_STACK=67108864 cargo test --locked -p claude-rust-core --no-fail-fast; cd .. && cargo test --locked -p nexus-redact

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tmp.fF220g31wT/claude-rust-core.log`: log of the run
- `logs/tmp.fF220g31wT/nexus-redact.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_173320Z_claude-rust_1b2d705`
