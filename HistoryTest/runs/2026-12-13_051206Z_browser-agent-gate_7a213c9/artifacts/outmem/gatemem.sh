#!/usr/bin/env bash
# NTI-77 route memory gate (the NTI-87 held-out ten tasks, twice, one route memory), 7B planner on the native runtime.
# Pass 1 learns only and acts like the NTI-87 held-out gate; pass 2 replays. Scratch launcher.
set -euo pipefail
cd /home/user/nexus-engine
export NEXUS_BROWSER_AGENT_ENDPOINT=http://127.0.0.1:11531
export NEXUS_BROWSER_AGENT_MODEL=qwen2.5-7b-instruct-q4_k_m
export NEXUS_BROWSER_AGENT_MEMORY_REPORT="$1/memory.json"
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 cargo test -q -p nexus-proxy --test nti10_browser_agent -- --ignored --nocapture --test-threads=1 gate_route_memory_repeat_ten_tasks_with_a_local_model
