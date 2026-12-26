#!/usr/bin/env bash
# Throwaway: the checks that the second merge of main makes necessary again.
set -uo pipefail
cd /home/user/wt-rustpin
export CARGO_TARGET_DIR=/home/user/nexus-engine/target CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 NEXUS_FED_MARIADB_DIR=/tmp/bml13/mariadb/mariadb-11.4.14-linux-systemd-x86_64 NEXUS_FED_PG_BIN=/usr/lib/postgresql/16/bin NEXUS_TEST_CHROMIUM=/opt/pw-browsers/chromium
D=/tmp/bml13/replay3; mkdir -p "$D"; : > "$D/out"
step() { local n=$1; shift; local t=$SECONDS; "$@" > "$D/$n.log" 2>&1; echo "$n exit $? $((SECONDS-t))s" >> "$D/out"; }
step metadata cargo metadata --locked --format-version 1 --no-deps
step fmt cargo fmt -- --check
step clippy cargo clippy --workspace --all-targets --locked -- -D warnings
step wasi cargo test -p nexus-proxy --locked cap1352_1353_wasi_bounded_memory_and_latency
step unit cargo test -p nexus-runtime --lib --bins --locked
step pkgs python3 -I /tmp/bml13/replay2/pkgs.py "$D/pkgs" nexus-ollama nexus-ternary-kernels nexus-catdb nexus-embodb nexus-mesh nexus-pq-sign nexus-proxy nexus-sitelearn nexus-swarm
step files python3 -I /tmp/bml13/grouptests.py "$D/files" nexus-runtime 14 bml13_int16_kernels bml13_panel_kernels bml13_pool_under_serial_guard bml14_latent_attention bml3_short_chain_verify ordered_reader fourth_mode_cap_contracts fourth_mode_xiv_api nxu_cli runtime_integration native_backends lc40_prefix_cache_default nns_moe lora_native
step release cargo build --release --workspace --locked
echo done >> "$D/out"
