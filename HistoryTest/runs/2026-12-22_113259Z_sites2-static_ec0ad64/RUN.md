# 2026-12-22_113259Z_sites2-static_ec0ad64 — sites2 prototype: media, build and static checks (policy, links, provenance, contrast, headers)

- **Date (UTC) / duration:** 2026-12-22T11:32:59Z / 1.9 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** ec0ad64089c064fe80c469b4143daa71f91e249e (plus uncommitted changes) / claude/project-thread-5yyjlx
- **Area / components under test:** sites2-static (build test)
- **Machine:** cloud container

## What was tested and why

The new sites2 prototype site (home, models, desktop and not-found pages). Checks that the committed web copies of pictures and sound match their sources and the manifests of the test runs they come from, that the committed pages match the templates, and that everything that would be published passes the static checker: no inline code, same-origin assets only, allow-listed outbound links, page and media digests, text alternatives, heading order, colour contrast of the theme tokens, response headers and content security policy, upload exclusions, and a privacy scrub.

## How it was run

Working tree on top of the named commit: the sites2/ folder and its docs pages are added in the same commit as this run. Three commands in order, each must exit 0: python3 -I sites2/tools/media.py --check; node sites2/tools/build.mjs --check; node sites2/tools/check.mjs. Node 22, Python 3 with Pillow 13.0.0. No network.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All three commands exited 0. The counts are in logs/. Passed is the number of commands, not of single checks; check.mjs prints its own count of checks.

passed 3, failed 0, skipped 0; exit code 0; duration 1.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I sites2/tools/media.py --check && node sites2/tools/build.mjs --check && node sites2/tools/check.mjs

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_113259Z_sites2-static_ec0ad64`
