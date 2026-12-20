#!/usr/bin/env bash
# Verify the CI numpy fix: run CAP-376 with the hash-locked venv as NEXUS_PYTHON (after the #503 replay frees cargo).
set -uo pipefail
# (run directly; container restarted)
cd [REDACTED:hostname]/nexus-engine
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 RUSTUP_TOOLCHAIN=stable
export NEXUS_REAL_MODELS=[REDACTED:hostname]/real-models NEXUS_PYTHON=/tmp/real-py/bin/python NEXUS_FED_MARIADB_DIR=[REDACTED:hostname]/mdb/mariadb-11.4.14-linux-systemd-x86_64
echo "=== with venv"; cargo test --release -p nexus-runtime --test fourth_mode_ix_x_real cap376 2>&1 | grep -E "^test |^test result|panicked|ModuleNotFound"; echo rc=${PIPESTATUS[0]}
echo "=== CAP376 DONE"
