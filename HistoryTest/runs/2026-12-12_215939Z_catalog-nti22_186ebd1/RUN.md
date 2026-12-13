# 2026-12-12_215939Z_catalog-nti22_186ebd1 — NTI-22/NTI-61 tool/MCP/app catalog import: licence + source on every entry

- **Date (UTC) / duration:** 2026-12-12T21:59:39Z / 17.3 s
- **Requested by / task or thread:** thread: Run tool, router and client studies
- **Commit / branch / PR:** 186ebd10094cde3359b63aaf76502d8ed7b4a032 / not recorded
- **Area / components under test:** catalog-nti22 (integration test)
- **Machine:** cloud container

## What was tested and why

Gate of NTI-22 (catalog entries carry licence + source) and NTI-61 (awesome-selfhosted read from its YAML data with licence/platform fields). Fresh import from pinned list clones must be byte-identical to the shipped registry/catalog files; an ND/NC list must be refused.

## How it was run

Lists cloned 2026-12-12 at awesome-selfhosted-data 6b8f3f3, punkpeye/awesome-mcp-servers d0271aa, sindresorhus/awesome bc98e51, hesreallyhim/awesome-claude-code 3b0e42c (CC-BY-NC-ND-4.0, must be refused). Licence files fetched by scripts/research/nti22_fetch_licences.py (5,065 + 674 repos; 4,735 + 480 found). Then /tmp/nti22/gate.sh (copied into artifacts): unit tests, three imports, refusal check, cmp with shipped files, stats, gate count. Spot check: 30 random licence-file MCP entries compared by hand with the first line of their licence text (artifacts/spotcheck.txt).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

7,105 entries (1,363 self-hosted apps, 5,066 MCP servers, 676 curated lists), 0 without licence or source. Fresh import identical to the shipped files. ND list refused. MCP servers: 4,677 (92.3%) with an SPDX id (MIT 3,7xx, Apache-2.0, AGPL-3.0 ...), 330 no licence file, 36 custom text, 7 mixed, 16 not fetched; 450 flagged licence_review. Spot check 30/30 right. First full import found a bug (GPL-3.0 and MPL-2.0 texts read as several licences because they name other GNU licences); fixed by anchoring GNU families on their dated title line before this run.

passed 7, failed 0, skipped 0 (tests); exit code 0; duration 17.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Clone the lists at the commits above into /tmp/nti22, run scripts/research/nti22_fetch_licences.py for the two Markdown lists, then bash artifacts/gate.sh

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/fetch.log`: other evidence
- `artifacts/fetch2.log`: other evidence
- `artifacts/gate.sh`: other evidence
- `artifacts/spotcheck.txt`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_215939Z_catalog-nti22_186ebd1`
