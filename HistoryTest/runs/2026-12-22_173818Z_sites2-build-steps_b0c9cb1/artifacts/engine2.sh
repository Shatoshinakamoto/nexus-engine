#!/usr/bin/env bash
# Throwaway: step 2 again in the same fresh clones. The first try only downloaded libraries and stalled on this
# container's proxy, so here cargo uses one plain connection per file (a setting for this proxy, not for visitors).
set -euo pipefail
cd /tmp/s2steps/work/nexus-engine
export CARGO_HTTP_MULTIPLEXING=false CARGO_NET_RETRY=10
date -u +%FT%TZ
python3 -I /tmp/s2steps/tools/timed.py cargo fetch --locked --target x86_64-unknown-linux-gnu
date -u +%FT%TZ
python3 -I /tmp/s2steps/tools/timed.py cargo build --release --locked -p nexus-proxy -p nexus-runtime
date -u +%FT%TZ
ls -l target/release | grep -E ' nexus-[a-z]+$' || true
