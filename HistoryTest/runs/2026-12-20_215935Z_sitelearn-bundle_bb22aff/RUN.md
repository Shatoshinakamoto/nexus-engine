# 2026-12-20_215935Z_sitelearn-bundle_bb22aff — SL-PC-5 cloud half: import the PC's signed semver.org bundle

- **Date (UTC) / duration:** 2026-12-20T21:59:35Z / 0.9 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** bb22aff5d5a6ce60322966ecf647a86ef5514c9d / not recorded
- **Area / components under test:** sitelearn-bundle (integration test)
- **Machine:** cloud container

## What was tested and why

Bundle exported on the owner's PC (nexus-site-bundle-v1, 474,466 bytes, Ed25519 + PQ signed, key e99de2e1...): refused as untrusted_publisher without the key listed; imported with it (20 pages, 188 passages); learning the same site again answers already_learned; ledger shows no page fetched and no host contacted

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bb22aff5d5a6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_215935Z_sitelearn-bundle_bb22aff`
