# Notes for 2026-12-07_065736Z_coord-wake-real_f5e5140

## 2026-12-07 06:58 UTC

Models: Qwen/Qwen2.5-0.5B-Instruct-GGUF q8_0 and q4_k_m via scripts/real/fetch_models.py (pinned). Weights not archived.

## 2026-12-07 06:58 UTC

Exit 101 came from the test harness: the q4_k_m model refused the prompt and ended before the message, and the test then called inject on an ended session. The q8_0 result (plain turn: changed course; context update: empty answer) stands. The harness now reports such models as skipped; re-run follows.
