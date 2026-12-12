# 2026-12-12_221906Z_pack_1129b9a — NTI-74 signature recall vs a Rust parser (syn 2) on nexus-engine: old line heuristic vs code-graph scanner

- **Date (UTC) / duration:** 2026-12-12T22:19:06Z / 8.9 s
- **Requested by / task or thread:** NTI-74 thread
- **Commit / branch / PR:** 1129b9a7f402111a757b21490c9e89e73f5300d5 / not recorded
- **Area / components under test:** pack (eval test)
- **Machine:** cloud container

## What was tested and why

Gate: signature recall >= 99% vs a parser on nexus-engine. Oracle: syn 2 full parse of every .rs file; each item's header tokens (vis, qualifiers, name, generics, params, return, where) must appear in the signature output (whitespace and // comments removed).

## How it was run

cargo run --release -p nexus-codescan --example nti74_signature_gate -- <repo root> misses.tsv

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 8.9 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `1129b9a7f402` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/misses.tsv`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_221906Z_pack_1129b9a`
