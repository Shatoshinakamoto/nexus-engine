# 2026-12-22_114102Z_sites2-deps_ec0ad64 — sites2 tool dependencies: OSV and npm audit (Pillow 13.0.0 has one open advisory, accepted)

- **Date (UTC) / duration:** 2026-12-22T11:41:02Z / 1.0 s
- **Requested by / task or thread:** thread "Prototype a new NEXUS site in sites2"
- **Commit / branch / PR:** ec0ad64089c064fe80c469b4143daa71f91e249e (plus uncommitted changes) / claude/project-thread-5yyjlx
- **Area / components under test:** sites2-deps (scan test)
- **Machine:** cloud container

## What was tested and why

The three third-party packages the sites2 build tools use, none of which is shipped to a visitor as code: Pillow 13.0.0 (media.py, makes web copies of pictures), @fontsource-variable/inter 5.3.2 and @fontsource-variable/space-grotesk 5.3.1 (source of the two vendored font files). Asked: does any have a known advisory at the pinned version.

## How it was run

Live lookups on the run date. Three POST requests to https://api.osv.dev/v1/query, each sending only the package name, ecosystem and version, then npm audit --audit-level=low in sites2/tools against the committed package-lock.json. TLS verification on. EPSS and the CISA KEV catalog were read separately the same day for the one advisory found (see results).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Pillow 13.0.0: 1 advisory, GHSA-rr9w-vmjp-9cg9 (alias CVE-2026-137940): ImageMath integer division and modulo can trigger a hardware exception. OSV lists database severity MODERATE and the vector CVSS:4.0/AV:L/AC:H/AT:P/PR:N/UI:P/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N, with no numeric score, and 'last affected 13.0.0' with no fixed version; 13.0.0 is the newest release. EPSS 0.00235 (percentile 0.1499, dated 2026-12-21). Not in the CISA KEV catalog (catalog release of 2026-12-18). Both font packages: 0 advisories. npm audit: 0 vulnerabilities.

passed 3, failed 1, skipped 0; duration 1.0 s.

## Failures and analysis

One open advisory in Pillow with no fixed release to move to. Not reachable in this use: sites2/tools/media.py never imports ImageMath, decodes PNG and JPEG files that are already in this repository only, and is a build-time tool that is not deployed. Recorded as an accepted risk in docs/SECURITY-LOG.md (2026-12-22) with a TODO(security) in sites2/tools/requirements.txt to move to the fixed release when one exists.

## Verdict: partial

The scan ran and its findings are recorded, but one advisory is open, so this is not a clean pass.

## How to reproduce

See section 7 of docs/commands/sites2-tools.md: the OSV query for pillow 13.0.0 and the two font packages, then: cd sites2/tools && npm audit --audit-level=low

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/advisories.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_114102Z_sites2-deps_ec0ad64`
