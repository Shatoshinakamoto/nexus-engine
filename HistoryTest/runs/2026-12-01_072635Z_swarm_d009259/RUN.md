# 2026-12-01_072635Z_swarm_d009259 — SWM-4 slice manifests and swarm ids: nexus-swarm tests + runtime GGUF manifest test

- **Date (UTC) / duration:** 2026-12-01T07:26:35Z / 2.8 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** d0092590fd61f030331d0f6667ddc6c8fdf999d6 / not recorded
- **Area / components under test:** swarm (unit test)
- **Machine:** cloud container

## What was tested and why

Manifest covers every byte (meta slices for gaps), round trip, rebuild files from slices, verify_slice, swarm id stable across copies and changed by one byte or another base, build refuses out-of-range/overflow/overlap/bad labels, decode refuses truncation/trailing bytes/bad format/huge counts/gaps/overlaps, have-map wire form and rarest-first; runtime: synthetic MoE GGUF copied = same swarm id, one flipped byte = different id, experts and meta slices present

## How it was run

cargo test -p nexus-swarm; cargo test -p nexus-runtime --lib swarm_manifest; clippy on nexus-swarm

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 39, failed 0, skipped 0 (tests); exit code 0; duration 2.8 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cargo test -p nexus-swarm && cargo test -p nexus-runtime --lib swarm_manifest

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_072635Z_swarm_d009259`
