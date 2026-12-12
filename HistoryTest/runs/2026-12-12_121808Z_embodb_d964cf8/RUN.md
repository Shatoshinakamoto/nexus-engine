# 2026-12-12_121808Z_embodb_d964cf8 — EMB-PC-11 vault and file journal on Windows

- **Date (UTC) / duration:** 2026-12-12T12:18:08Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** d964cf803 / not recorded
- **Area / components under test:** embodb (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

EMB-17 vault and EMB-18b file journal on NTFS.

## How it was run

Debug tests, then journal-bench (debug and release, 300 actions, empty A: folder), release tests, ACL listing of a throwaway vault.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Debug tests 12 passed, 2 failed. Debug journal-bench crashed. Release journal-bench: restored 300, tree_identical true, undo 716 ms, mean action 1.93 ms. Release test outcome is in the log; counts here are the debug run.

passed 12, failed 2, skipped 0.

## Failures and analysis

1) The debug build of the nexus-embodb command overflows the main thread stack on Windows (0xC00000FD) for every command tried, including --help. The vault CLI test and the debug journal-bench fail because of it. The release build works. Windows gives the main thread 1 MiB by default, which fits the symptom; the exact frame was not identified. Product fault, debug builds only as far as seen.
2) saga_fs journal_file_reopens_and_refuses_other_kinds: all its checks pass, then remove_dir_all at line 371 fails with error 32 because the journal (s) is still open. Test clean-up fault.

## Verdict: partial

Release benchmark meets the target, but the specified debug test command fails.

## How to reproduce

Check out commit `d964cf803` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/emb-pc-11-acl.txt`: log of the run
- `logs/emb-pc-11-bench.err`: log of the run
- `logs/emb-pc-11-tests-release.log`: log of the run
- `logs/emb-pc-11-tests.log`: log of the run
- `logs/emb-pc-11-vault.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/emb-pc-11-bench-release.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_121808Z_embodb_d964cf8`
