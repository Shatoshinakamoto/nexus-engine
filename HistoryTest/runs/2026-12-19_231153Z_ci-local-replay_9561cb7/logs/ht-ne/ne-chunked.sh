#!/usr/bin/env bash
# Local replay of the CI workspace test step in chunks, so the debug test build fits the cloud disk:
# each test binary's build output is deleted after it has run (regenerable Cargo cache; owner OK 2026-12-19).
set -uo pipefail
cd /home/user/nexus-engine
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 RUST_BACKTRACE=1 RUSTUP_TOOLCHAIN=stable
export CARGO_TARGET_DIR=/home/user/nexus-engine/target NEXUS_FED_MARIADB_DIR=/home/user/mdb/mariadb-11.4.14-linux-systemd-x86_64
SKIP="--skip cap340_contrastive_decoding_on_a_real_model_pair --skip cap358_confidence_colours_stream_from_a_real_model --skip cap376_citation_entailment_on_a_real_nli_model --skip cap382_orthogonal_advocate_slice_real_model --skip swp_r10_evidence_check_rejects_the_bridge_and_accepts_the_answer"
B=target/debug/build
clean_new(){ # delete build dirs of package $1 newer than marker (test binaries just run)
  find "$B/$1" -mindepth 1 -maxdepth 1 -type d -newer /tmp/chunk.marker -exec rm -rf {} + 2>/dev/null; }
run(){ echo "### $*"; cargo test --no-fail-fast "$@" -- $SKIP 2>&1 | grep -E "^     Running|^test result|panicked at|^test .* FAILED$|^error"; echo "rc=${PIPESTATUS[0]}"; }
for p in nexus-store nexus-airlock nexus-packer nexus-proxy nexus-catdb nexus-codescan nexus-pq-sign nexus-redact nexus-embodb nexus-mesh nexus-zk-audit nexus-p2p-profile nexus-router9 nexus-tls nexus-detect nexus-ollama nexus-ternary-kernels nexus-fm-sys nexus-gpu-backends nexus-nxdb nexus-p2p-core nexus-p2pg nexus-sitelearn nexus-codeingest nexus-swarm nexus-ir nexus-weightpack nexus-federation; do
  touch /tmp/chunk.marker; run -p "$p"; clean_new "$p"
done
touch /tmp/chunk.marker; run -p nexus-runtime --lib --bins
for t in $(ls crates/nexus-runtime/tests/*.rs | xargs -n1 basename | sed 's/\.rs$//'); do
  touch /tmp/chunk.marker; run -p nexus-runtime --test "$t"; clean_new nexus-runtime
done
run -p nexus-runtime --doc
df -h / | tail -1
echo "=== CHUNKED DONE"
