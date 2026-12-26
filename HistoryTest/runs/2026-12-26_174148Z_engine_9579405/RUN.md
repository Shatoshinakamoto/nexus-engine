# 2026-12-26_174148Z_engine_9579405 — Real-run bugs, a new Windows identity per helper run, read-only mission runs, totals

- **Date (UTC) / duration:** 2026-12-26T17:41:48Z / not recorded
- **Requested by / task or thread:** Audit and finish all roadmaps
- **Commit / branch / PR:** 95794055a58f6be54970beff2d193316c6d49965 / claude/engine-pc-records-1798302412
- **Area / components under test:** engine (integration test)
- **Machine:** cloud container

## What was tested and why

The changes of this branch: text models inside composites (RRB-013), the offline switch (RRB-037), read-only mission runs and lost changes in Workflows, sandboxes of helper programs, and the census of the roadmap.

## How it was run

Linux cloud container, 4 CPUs, debug builds. Only the tests of the changed parts ran, not the whole workspace. The composite tests ran before the last merge of main and the texts of the pages; the code they test did not change after that. The browser test drives the built interface with its demo bridge in Chromium. The Windows code was type-checked and linted for x86_64-pc-windows-gnu; nothing ran on Windows.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-proxy 31, nexus-runtime 50 and 3, nexus-ollama 16, interface unit tests 811 (2 skipped), browser checks 389, census 14. clippy with -D warnings: no warning in the four crates.

passed 1314, failed 0, skipped 2.

## Failures and analysis

No failure in these logs. Before them, one interface test expected the old word Sandbox in a text and was changed with the text. The first clippy run was stopped by the memory limit of the machine and passed with one job. Open: the changed Windows helpers have not run on Windows (row PRC-79).

## Verdict: pass

Every listed test passed. The Windows part is checked by the compiler only and has its own open row.

## How to reproduce

Run the commands on the commit.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/census-test.log`: log of the run
- `logs/clip.log`: log of the run
- `logs/px.log`: log of the run
- `logs/px2.log`: log of the run
- `logs/rt.log`: log of the run
- `logs/rt2a.log`: log of the run
- `logs/uismoke.log`: log of the run
- `logs/uiunit.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_174148Z_engine_9579405`
