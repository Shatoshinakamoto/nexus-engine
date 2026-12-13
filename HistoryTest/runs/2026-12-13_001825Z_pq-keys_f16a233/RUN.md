# 2026-12-13_001825Z_pq-keys_f16a233 — NTI-PC-91 fix: private key files (create owner-only, refuse wider ACL/mode)

- **Date (UTC) / duration:** 2026-12-13T00:18:25Z / 6.3 s
- **Requested by / task or thread:** thread: Add post-quantum signatures to NEXUS (NTI-91 follow-up)
- **Commit / branch / PR:** f16a23381e5d3fcca9104cf290bd06c8feb057f8 / not recorded
- **Area / components under test:** pq-keys (unit test)
- **Machine:** cloud container

## What was tested and why

Key loaders after the NTI-PC-91 finding (Windows key files only inherited the folder ACL): new key_file.rs + winacl.rs; Ed25519 and ML-DSA-65 key files created owner-only before writing, and refused on load when others can read or replace them. Unix half tested here; Windows half compile-checked (clippy, x86_64-pc-windows-gnu) and needs the PC rerun.

## How it was run

CARGO_INCREMENTAL=0 cargo test -p nexus-runtime --lib -- key_file pq_signing media_signing nxu:: ; then --test nxu_cli

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 34, failed 0, skipped 0 (tests); exit code 0; duration 6.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `f16a23381e5d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_001825Z_pq-keys_f16a233`
