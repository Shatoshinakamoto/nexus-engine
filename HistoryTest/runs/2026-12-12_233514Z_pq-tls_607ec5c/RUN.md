# 2026-12-12_233514Z_pq-tls_607ec5c — NTI-91/92 targeted suites on the aws-lc-rs provider and .nxu v2

- **Date (UTC) / duration:** 2026-12-12T23:35:14Z / not recorded
- **Requested by / task or thread:** thread: Add post-quantum signatures to NEXUS (NTI-91, NTI-92)
- **Commit / branch / PR:** 607ec5c6 / not recorded
- **Area / components under test:** pq-tls (unit test)
- **Machine:** cloud container

## What was tested and why

After moving the root workspace TLS provider from ring to aws-lc-rs (NTI-92) and adding hybrid Ed25519 + ML-DSA-65 .nxu signatures (NTI-91): every crate whose TLS provider or reqwest/ureq clients changed, plus the .nxu signer/verifier, CLI and network-training labs.

## How it was run

bash nti92_suite.sh (archived as input): cargo test for nexus-tls, nexus-p2p-core, nexus-swarm, nexus-router9, nexus-sitelearn, nexus-federation --lib, nexus-runtime lib filtered to nxu/pq_signing/network_training/replay_receipt/media_signing/p2pg/aggregate_job/passive_train, nexus-runtime tests nxu_cli/p2pg_stage/network_training_sybil_lab/network_training_relay_lab/p2p_profile/nti79_lmstudio_ws, nexus-proxy tests events_tokens_tuning/p2p_profile. Before it: cargo check --workspace --all-targets passed.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

384 passed, 0 failed in the suite. The last step (nexus-proxy two tests) did not run: the disk filled while linking (os error 28). After deleting target/debug/incremental it was re-run separately (second log): 2 passed, 0 failed. nexus-tls handshake test: hybrid X25519MLKEM768 negotiated NEXUS-to-NEXUS, X25519 with a classical-only server.

passed 386, failed 0, skipped not counted.

## Failures and analysis

No test failed. The suite exit code is 1 only because of the out-of-disk build error in its last step.

## Verdict: pass

No reason recorded.

## How to reproduce

cargo check --workspace --all-targets && bash input/nti92_suite.sh; then CARGO_INCREMENTAL=0 cargo test -p nexus-proxy --test events_tokens_tuning --test p2p_profile

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nti92_proxy.log`: log of the run
- `logs/nti92_suite.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/nti92_suite.sh`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_233514Z_pq-tls_607ec5c`
