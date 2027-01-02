# 2027-01-02_135921Z_runtime_bca45c9 — PR 607 on the joint engine merge base 20e336fb

- **Date (UTC) / duration:** 2027-01-02T13:59:21Z / not recorded
- **Requested by / task or thread:** uncensored variants thread
- **Commit / branch / PR:** bca45c9df477fa7065441ff42e74b6dc3c5c7ec7 / PR 607
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

PR 607 (uncensored variants) merged on the second joint engine merge, before pushing.

## How it was run

Release build, golden CLI outputs, fmt, clippy, claude-ui, claude-rust-core, e2e tiers 1-4, nexus-runtime lib and bins, Python tests. Runtime integration test files ran in 9 batches on base f120f2e74; base 20e336fb then changed sd_blocks/conv.rs, setup_host.rs, three file headers and one test, and clippy, lib/bins, nxdb81_prefix_latent, claude-rust-core, claude-ui, e2e and Python were re-run.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

claude-ui 956/956, claude-rust-core 869, runtime lib 2128, e2e tiers 1-4 exit 0, clippy 0, 9 runtime test batches exit 0, Python 361 of 362.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

One Python test: MASTER-ROADMAP-CHECKLIST is stale; the joint merge regenerates it once. Real-model CI step, MariaDB federation, fuzz, container and Windows jobs were not run.

## Verdict: partial

One expected generated-file failure and some CI jobs not run.

## How to reproduce

Check out commit `bca45c9df477` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/rec/clippy.log`: log of the run
- `logs/rec/crc3.log`: log of the run
- `logs/rec/e2e1.log`: log of the run
- `logs/rec/e2e2.log`: log of the run
- `logs/rec/e2e3.log`: log of the run
- `logs/rec/e2e4.log`: log of the run
- `logs/rec/py.log`: log of the run
- `logs/rec/rt-aa.log`: log of the run
- `logs/rec/rt-ab.log`: log of the run
- `logs/rec/rt-ac.log`: log of the run
- `logs/rec/rt-ad.log`: log of the run
- `logs/rec/rt-ae.log`: log of the run
- `logs/rec/rt-af.log`: log of the run
- `logs/rec/rt-ag.log`: log of the run
- `logs/rec/rt-ah.log`: log of the run
- `logs/rec/rt-ai.log`: log of the run
- `logs/rec/rtlib.log`: log of the run
- `logs/rec/summary.log`: log of the run
- `logs/rec/ui.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2027-01-02_135921Z_runtime_bca45c9`
