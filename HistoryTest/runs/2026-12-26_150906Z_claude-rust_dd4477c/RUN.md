# 2026-12-26_150906Z_claude-rust_dd4477c — Sharing folder, waiting notes and secret check on Windows: core library

- **Date (UTC) / duration:** 2026-12-26T15:09:06Z / not recorded
- **Requested by / task or thread:** FocusQueue and Kairos-IDE concepts plan
- **Commit / branch / PR:** dd4477cc90fba7e9607d11859c45742ceeb5fcd8 / not recorded
- **Area / components under test:** claude-rust (unit test)
- **Machine:** user PC (Windows)

## What was tested and why

Everything the cloud cannot show for FQK-6, 7, 13 and 42: rights of an exported folder, junctions, line ends of the format page.

## How it was run

Built from the public branch on a Windows PC in a normal PowerShell without administrator rights; nexus-database at efd636a beside it.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

726 passed, 17 failed, 4 ignored. All hand-off, coordinator, board, thread documenter, canary and approval tests passed.

passed 726, failed 17, skipped 4.

## Failures and analysis

The 17 failures also happen on main at fcc344719, so this change did not cause them. Most are tests that expect Unix paths or programs.

## Verdict: partial

No reason recorded.

## How to reproduce

Check out commit `dd4477cc90fb` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/fqk-ide-run2-part3.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_150906Z_claude-rust_dd4477c`
