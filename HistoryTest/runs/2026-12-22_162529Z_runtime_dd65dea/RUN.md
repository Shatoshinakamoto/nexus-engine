# 2026-12-22_162529Z_runtime_dd65dea — Sandbox refusals after the fix: every sandbox refuses what it promises, the helpers still work

- **Date (UTC) / duration:** 2026-12-22T16:25:29Z / 107.7 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** dd65deae0d43e6a9fe98daef529412572da0c2e7 / claude/engine-sandbox-refusals-179795117910327
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Whether each of the six helper sandboxes of the runtime refuses the calls that it promises to refuse, now that all of them use one reviewed list (crates/nexus-runtime/src/syscall_policy.rs). A child process goes into the real sandbox and makes 81 calls; the parent compares the answers of the kernel and the files before and after. The document parser and Tesseract then convert real files inside their sandboxes, so that a list that refuses too much is seen as well.

## How it was run

cargo test of three test files on Linux 6.18 x86_64, in a container as root. without_a_sandbox_the_attempts_work makes the same calls without a sandbox and shows that they work there. The same tests failed 6 of 8 on the unchanged sandbox code: run 2026-12-22_150141Z_runtime_eebb02d.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 19, failed 0, skipped 0 (tests); exit code 0; duration 107.7 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

git checkout the commit above; install tesseract-ocr with the English data for nti104_ocr; then run the command in command.txt.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_162529Z_runtime_dd65dea`
