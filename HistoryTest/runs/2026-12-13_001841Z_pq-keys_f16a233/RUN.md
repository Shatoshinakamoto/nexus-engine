# 2026-12-13_001841Z_pq-keys_f16a233 — NTI-PC-91 Linux half: PC-signed v1/v2 .nxu verified on Linux; Linux-signed v2 made for the PC

- **Date (UTC) / duration:** 2026-12-13T00:18:41Z / not recorded
- **Requested by / task or thread:** thread: Add post-quantum signatures to NEXUS (NTI-91)
- **Commit / branch / PR:** f16a23381e5d3fcca9104cf290bd06c8feb057f8 / not recorded
- **Area / components under test:** pq-keys (manual test)
- **Machine:** cloud container

## What was tested and why

Cross-machine half of NTI-PC-91: files signed on the owner's Windows PC at a9935428 (nti91-pc-signed.zip from the project library: v2.nxu, v1.nxu, base, adapter, no keys) verified with the Linux build; a Linux-signed v2 file made for the PC to verify.

## How it was run

nexus-runtime update verify {v2,v1}.nxu --base base.safetensors [--require-pq]; update sign --adapter ad.safetensors --base base.safetensors --arch llama --alpha 8 with a throw-away key in /tmp; zip linux-v2.nxu + base + adapter (no keys) to the library as nti91-linux-signed.zip.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

PC v2.nxu: ok (v 2, pq_key_id 0f3c34f26dc56e21), also with --require-pq. PC v1.nxu: ok without, refused pq_required (exit 1) with --require-pq. Linux v2 signed (key_id 9485ba630833fd0b, pq_key_id 2b481e9a69decbc8) and verifies with --require-pq. Throw-away key files 0600 in a 0700 folder.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

unzip nti91-pc-signed.zip; nexus-runtime update verify v2.nxu --base base.safetensors --require-pq

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nti91-linux-sign.log`: log of the run
- `logs/nti91pc-verify.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_001841Z_pq-keys_f16a233`
