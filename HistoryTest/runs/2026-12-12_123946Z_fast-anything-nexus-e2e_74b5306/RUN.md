# 2026-12-12_123946Z_fast-anything-nexus-e2e_74b5306 — nexus fast + nexus as fast-anything's agent (task on stdin), MOCK scripted model: plumbing only

- **Date (UTC) / duration:** 2026-12-12T12:39:46Z / 58.8 s
- **Requested by / task or thread:** Plan native tools and integrations for NEXUS (NTI-40)
- **Commit / branch / PR:** 74b53065bb15ddcf55c11a6f598d85186b3f50f3 (plus uncommitted changes) / not recorded
- **Area / components under test:** fast-anything-nexus-e2e (e2e test)
- **Machine:** cloud container

## What was tested and why

Checks the NTI-40 hand-offs: nexus fast runs the vendored fast-anything; fast-anything profiles upstream's fuzzy-dedupe Python example and hands TASK.md on stdin to nexus as its agent; nexus talks to a MOCK scripted model that writes upstream's reference port; fast-anything builds it and replays recorded calls. Also checks stdin task refusals (empty, over 256 KiB) and that a relative NEXUS_FAST_ANYTHING_BIN is refused. MOCK model: says nothing about real model quality or real port speed.

## How it was run

scripts/research/fast_anything_nexus_e2e.sh from the checkout root, with target/fast-anything/debug/fast-anything and claude-rust/target/debug/nexus built from this commit plus uncommitted agent_fast.rs/nexus.rs changes (committed right after this run).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 58.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/vendor/fast_anything_sync.py test; (cd claude-rust && cargo build -p claude-rust-core --bin nexus); scripts/research/fast_anything_nexus_e2e.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_123946Z_fast-anything-nexus-e2e_74b5306`
