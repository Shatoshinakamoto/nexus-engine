#!/usr/bin/env bash
# NTI-132: the second held-out set (10 new tasks on More -> Company pages), 7B planner on the native runtime.
set -euo pipefail
cd /home/user/nexus-engine
export NEXUS_BROWSER_AGENT_ENDPOINT=http://127.0.0.1:11531
export NEXUS_BROWSER_AGENT_MODEL=qwen2.5-7b-instruct-q4_k_m
export NEXUS_BROWSER_AGENT_HELDOUT2_REPORT="$1/report-ho2-noguards.json"
export NEXUS_BROWSER_AGENT_NO_GUARDS=1
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -q -p nexus-proxy --test nti10_browser_agent -- --ignored --nocapture --test-threads=1 gate_held_out_two_ten_tasks_with_a_local_model
