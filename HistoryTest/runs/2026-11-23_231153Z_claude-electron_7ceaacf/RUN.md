# 2026-11-23_231153Z_claude-electron_7ceaacf — Electron main-process unit tests (125 tests) with the setup host

- **Date (UTC) / duration:** 2026-11-23T23:11:53Z / 5.3 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread: PR 4b, first-run setup
- **Commit / branch / PR:** 7ceaacf82c058027ddd306a4db4d7e9cc4eadd6c / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (unit test)
- **Machine:** cloud container

## What was tested and why

Every unit test of the Electron shell at the first-run setup commit. New: test/setup.test.ts (programs found only in the bundled folder, the checkout and absolute PATH folders (CWE-427); a linked settings file is not offered (CWE-59); the engine state file must be the person's own SQLite file that no one else can change: modes, sticky folder, other owner, link, not SQLite, folder, missing, bad paths (CWE-73, CWE-732); the Windows user-folder rule with links resolved; the Studio import offers the engine state only after the disk checks and never its security switches; size caps and allow-listed sources (CWE-400, CWE-20); the other variant's settings with its engine state checked again; Ollama asked on loopback with limits (CWE-918, CWE-400) and its problems in plain words); in bridge.test.ts setup.checkProgram runs only an allowed, plain, existing program path (CWE-427, CWE-862), the bundled copy is checked without a dialog and recorded, setup.find, importPreview and ollama use the shell's own paths, a refused engine state file is refused before the settings dialog, catalog search follows the privacy switch; in supervisor.test.ts nothing starts by itself before setup is done, a refused engine state file keeps the proxy stopped, a stop or shutdown returns only after pids.json is up to date with no temporary file left, and a stop whose exit never comes keeps the record.

## How it was run

npm test (tsx --test test/*.test.ts) in claude-electron.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 125, failed 0, skipped 0 (tests); exit code 0; duration 5.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `7ceaacf82c05` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_231153Z_claude-electron_7ceaacf`
