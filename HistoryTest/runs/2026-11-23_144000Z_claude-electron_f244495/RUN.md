# 2026-11-23_144000Z_claude-electron_f244495 — Manual check: Chromium spell-check dictionary download at start-up (net log)

- **Date (UTC) / duration:** 2026-11-23T14:40:00Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron shell step)
- **Commit / branch / PR:** f244495 / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (manual test)
- **Machine:** cloud container

## What was tested and why

Whether the Electron app contacts any outside host when it starts and sits idle (plan section 4.6: no network request on its own except catalog search). Three manual launches of the in-progress shell with Chromium's network log.

## How it was run

As the user claude under xvfb-run: electron . --nexus-data-dir=<temp> --log-net-log=<temp>/netlog.json, left idle, then stopped. Launches 1 and 2: webRequest filters on both sessions and setSpellCheckerEnabled(false). Launch 3: additionally setSpellCheckerDictionaryDownloadURL('file:///nonexistent-nexus-dictionaries/') right after each session is created (main.ts quietSpellChecker).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Launches 1 and 2: the net log shows GET https://redirector.gvt1.com/edgedl/chrome/dict/en-us-10-2.bdic (Chromium's Hunspell dictionary download), which does not pass through webRequest and is not stopped by turning the spell checker off. Launch 3: the only URL in the net log is file:///nonexistent-nexus-dictionaries/en-us-10-2.bdic, refused by the browser-process loader (ERR_UNKNOWN_URL_SCHEME); no connection to any outside host.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

Product finding (privacy, CWE-359): an idle app contacted a Google server at every start. Fixed in main.ts (quietSpellChecker) and committed in 7071daf.

## Verdict: invalid

Ran on uncommitted working-tree code (HEAD was f244495, the shell was not committed yet), so the result cannot be tied to a commit. Kept as the evidence of the finding. The committed fix is verified by run 2026-11-23_151346Z_claude-electron_e5cadeb (check 19: the net log holds only the refused file: URL and a canary HTTP proxy received nothing).

## How to reproduce

Build the app (npm run build), remove quietSpellChecker() from main.ts, start it with --log-net-log and look for redirector.gvt1.com in the log; restore the call and repeat.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/tmp.GTfunN6JFA/after-fix.netlog.json`: other evidence
- `artifacts/tmp.GTfunN6JFA/before-fix-1.netlog.json`: other evidence
- `artifacts/tmp.GTfunN6JFA/before-fix-2.netlog.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_144000Z_claude-electron_f244495`
