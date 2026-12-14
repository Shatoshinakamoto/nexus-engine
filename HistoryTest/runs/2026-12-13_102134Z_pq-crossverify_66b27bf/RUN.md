# 2026-12-13_102134Z_pq-crossverify_66b27bf — NTI-PC-106 Linux half: PC-signed hybrid embodied pack verifies on Linux

- **Date (UTC) / duration:** 2026-12-13T10:21:34Z / 0.1 s
- **Requested by / task or thread:** Claude (NTI thread)
- **Commit / branch / PR:** 66b27bf183095ca4e1ada5ee40ffbf6437a4a23f / not recorded
- **Area / components under test:** pq-crossverify (integration test)
- **Machine:** cloud container

## What was tested and why

pc.nxpack from nti106-pc-signed.zip (zip sha256 cf0fd64e938d96b9d63fc1e325d7a1f5c88be19f6080281994c6af3920086ba7, signed on the owner's Windows PC in run NTI-PC-106) verified by the Linux nexus-embodb with NEXUS_REQUIRE_PQ=1; wrong key and one flipped byte refused

## How it was run

scripts/research/nti106_pc_crossverify.sh target/debug/nexus-embodb <extracted zip>

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

unzip nti106-pc-signed.zip -d x && cargo build -p nexus-embodb --bin nexus-embodb && scripts/research/nti106_pc_crossverify.sh target/debug/nexus-embodb x

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-public-key.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_102134Z_pq-crossverify_66b27bf`
