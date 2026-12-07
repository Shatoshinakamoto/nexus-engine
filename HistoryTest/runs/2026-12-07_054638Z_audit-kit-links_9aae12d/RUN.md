# 2026-12-07_054638Z_audit-kit-links_9aae12d — Reachability of the 81 auditor reference and tool-guide URLs (QAH-3)

- **Date (UTC) / duration:** 2026-12-07T05:46:38Z / 20.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 9aae12d040104cc2160bb4c08291c67696a3c6da (plus uncommitted changes) / not recorded
- **Area / components under test:** audit-kit-links (other test)
- **Machine:** cloud container

## What was tested and why

Each catalog URL fetched once (curl -L, TLS verified) through the cloud proxy. 200/3xx counts as reachable.

## How it was run

linkcheck.sh (artifact) over all.txt (artifact), the URLs extracted from audit_kit.rs

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 20.2 s.

## Failures and analysis

github.com pages answer 403 from the cloud proxy policy (not a dead link); cisa.gov answers 403 to scripted clients; csrc.nist.gov timed out / 503 at the time. These could not be verified from the cloud and are marked unverified, not passed. npm-run-script was 404 and was fixed to npm-run before this run.

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

./linkcheck.sh all.txt from a network without the proxy policy

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/all.txt`: other evidence
- `artifacts/linkcheck.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_054638Z_audit-kit-links_9aae12d`
