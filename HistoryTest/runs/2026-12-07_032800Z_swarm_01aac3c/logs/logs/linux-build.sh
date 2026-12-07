#!/usr/bin/env bash
# SWM-13 two-node NAT run: builds the Linux nexus-runtime and nexus-stuns inside the pinned rust image
# (rust:1.99.1-bookworm@sha256:4715c3ad...; 1.90 from the stuns Containerfile is too old for candle-core 0.11.1).
# Runs rootless in Podman machine nexus-a. Source is mounted read-only; the cargo target and registry
# cache live on named volumes on the nexus-a disk (on A:).
# SECURITY: --locked keeps the build to the reviewed Cargo.lock (SSDF PS.3); -j 3 keeps the PC light.
set -euo pipefail
# Use the toolchain baked into the pinned image, never a fresh "stable" download.
export RUSTUP_TOOLCHAIN=1.99.1
export CARGO_TARGET_DIR=/target
cd /src
start=$(date +%s)
cargo build --release --locked -j 3 -p nexus-runtime --bin nexus-runtime -p nexus-swarm --bin nexus-stuns
echo "rc=0 seconds=$(( $(date +%s) - start ))"
