# 2026-12-22_150141Z_runtime_eebb02d — Sandbox refusals before the fix: six of eight tests fail

- **Date (UTC) / duration:** 2026-12-22T15:01:41Z / 4.9 s
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** eebb02d892994655fd12d7671dd5504758da52c4 / claude/engine-sandbox-refusals-179795117910327
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

Whether the calls that each helper sandbox promises to refuse are refused by the kernel. A child process goes into the real sandbox and makes about 60 calls; the parent compares the answers (EPERM, or ENOSYS for calls newer than the filters) and the files before and after. This run is on the unchanged sandbox code, to confirm a gap that was found by reading: the document parser's filter refuses open and openat but not openat2, creat and io_uring.

## How it was run

cargo test of tests/sandbox_refusals.rs on Linux 6.18 x86_64 as root, with user namespaces and Landlock available. The test without_a_sandbox_the_attempts_work makes the same calls without a sandbox and shows that they work there.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 6, skipped 0 (tests); exit code 101; duration 4.9 s.

## Failures and analysis

Expected and wanted: they are the evidence for the gap. The document parser could open and create files with openat2 and creat, set up io_uring, and empty, rename, link, create and re-date files by name. A program started with the parser's profile that does not imprison itself had no filter at all. The speech and converter sandboxes left io_uring open; the read-only helper and the store writer missed fchmodat2 or pidfd_getfd and every call newer than Linux 6.10.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

git checkout eebb02d89 && cargo test -p nexus-runtime --test sandbox_refusals

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_150141Z_runtime_eebb02d`
