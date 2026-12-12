# 2026-12-12_214351Z_develop-fast-card_c53961a — NTI-41 real flow: Speed up card scan, port (MOCK model writes upstream reference port), verify, enable, disable through 

- **Date (UTC) / duration:** 2026-12-12T21:43:51Z / 34.3 s
- **Requested by / task or thread:** Integrate fast-anything into NEXUS
- **Commit / branch / PR:** c53961a97e11561a391c8fc9ce3730954e341921 / not recorded
- **Area / components under test:** develop-fast-card (e2e test)
- **Machine:** cloud container

## What was tested and why

NTI-41 gate (desktop flow; native dialogs scripted): real fast-anything + real nexus agent; scan ranks fuzzy.find_duplicates first; port verified; enable refused when declined, allowed with source SHA-256; app output identical; disable restores the original file byte for byte. The model is a MOCK that pastes upstream's reference port: this proves the plumbing, not model quality (that is NTI-44).

## How it was run

cargo build --release --locked --manifest-path third_party/fast-anything/Cargo.toml; cargo build -p claude-rust-core --bin nexus (claude-rust); NEXUS_REAL_FAST=1 cargo test --lib fast_card -- --include-ignored --nocapture

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 2, failed 0, skipped 0 (tests); exit code 0; duration 34.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `c53961a97e11` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_214351Z_develop-fast-card_c53961a`
