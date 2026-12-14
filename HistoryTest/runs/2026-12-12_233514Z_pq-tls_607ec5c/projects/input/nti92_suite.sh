#!/usr/bin/env bash
# NTI-91/92 targeted suites: crates whose TLS provider or reqwest clients changed, plus the .nxu signer/verifier.
set -uo pipefail
fail=0
run() { echo "=== $*"; "$@" || fail=1; }
run cargo test -p nexus-tls
run cargo test -p nexus-p2p-core
run cargo test -p nexus-swarm
run cargo test -p nexus-router9
run cargo test -p nexus-sitelearn
run cargo test -p nexus-federation --lib
run cargo test -p nexus-runtime --lib -- nxu pq_signing network_training replay_receipt media_signing p2pg aggregate_job passive_train
run cargo test -p nexus-runtime --test nxu_cli --test p2pg_stage --test network_training_sybil_lab --test network_training_relay_lab --test p2p_profile --test nti79_lmstudio_ws
run cargo test -p nexus-proxy --test events_tokens_tuning --test p2p_profile
exit $fail
