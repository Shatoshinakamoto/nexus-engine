# 2026-12-12_131532Z_mesh_001c0d2 — FM-PC-13 TPM key sealing fails on this PC

- **Date (UTC) / duration:** 2026-12-12T13:15:32Z / not recorded
- **Requested by / task or thread:** single PC pass
- **Commit / branch / PR:** 001c0d2c1 / not recorded
- **Area / components under test:** mesh (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

CAP-236 with the real TPM 2.0 (AMD firmware TPM) and nexus-mesh --features tpm.

## How it was run

Unit test, then nexus-mesh status on a throwaway node with key_protection = tpm, then a probe of key types with unnamed keys.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

The unit test passes but uses a stand-in sealer. The real node fails closed with tpm_rsa3072_unsupported; no clear key was written and no key was left in Windows. Key types: RSA 2048: ok (2048 bit); RSA 3072: refused: The parameter is incorrect.; RSA 4096: refused: The parameter is incorrect.; ECDH_P256 0: ok (256 bit); ECDH_P384 0: ok (384 bit); ECDSA_P256 0: ok (256 bit); ECDSA_P384 0: ok (384 bit)

passed 1, failed 1, skipped 0.

## Failures and analysis

open_tpm asks for RSA-3072, which this PC's provider refuses.

## Verdict: fail

The sealed master key could not be created, so open, reopen and copy were not testable.

## How to reproduce

Check out commit `001c0d2c1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/tpm-real.txt`: log of the run
- `logs/tpm.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- `results/tpm-probe.txt`: result file

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_131532Z_mesh_001c0d2`
