# 2026-12-22_190101Z_approval-desktop_1f3e627 — Ask me first for tools you run yourself, with the real gateway and proxy; sandbox labels

- **Date (UTC) / duration:** 2026-12-22T19:01:01Z / not recorded
- **Requested by / task or thread:** thread Fix false safety claims in NEXUS
- **Commit / branch / PR:** 1f3e627a5875d1d2ab65cf74e0a61c316d5b3251 (plus uncommitted changes) / not recorded
- **Area / components under test:** approval-desktop (integration test)
- **Machine:** cloud container

## What was tested and why

Runs that a person starts from Tools, a macro or a workflow when the tool is set to "Ask me first": before, the window reported them as finished although the MCP gateway had held them. Also the settings and import texts about entries that hold nothing, the marks of a tested .nxmcp.json, and the sandbox labels of nexus --check and --challenge.

## How it was run

Unit and bridge tests of the desktop core with parity fixtures, the packaging tests, the window's tests, the whole nexus-proxy suite on the merged tree and clippy with warnings as errors. The last command starts the real MCP gateway with a fixture server and the real proxy; an ignored Rust test then plays the person's answers through the shell's own code. The fixture writes one line per run, so the file shows what really ran.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Desktop core 725 passed and 20 ignored (they need real services or files), packaging 51, window 697 of 700 with 3 skipped, nexus-proxy 604 passed and 15 ignored, real services 5 of 5 checks. With the real services: one yes ran one held write; a no ran nothing; a workflow with two held steps asked for each with its arguments, stopped at the step that was refused and left nothing waiting; the same workflow with every yes ran all four steps once. The file holds one, two, two, three.

passed 2082, failed 0, skipped 38.

## Failures and analysis

None in the recorded runs. The first compile of the proxy tests failed on a test literal, which was corrected before.

## Verdict: pass

All tests passed and each approved call ran exactly once.

## How to reproduce

Run the commands above at the commit; docs/commands/nti86-held-checks.md describes the last one.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/evd/clippy.log`: log of the run
- `logs/evd/core.log`: log of the run
- `logs/evd/held/result.json`: log of the run
- `logs/evd/held/test.log`: log of the run
- `logs/evd/i18n.log`: log of the run
- `logs/evd/proxy.log`: log of the run
- `logs/evd/shell.log`: log of the run
- `logs/evd/ui-types.log`: log of the run
- `logs/evd/ui.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_190101Z_approval-desktop_1f3e627`
