# Notes for 2026-12-07_041700Z_runtime-sweep-http_80f9480

## 2026-12-07 05:52 UTC

Cost finding that holds regardless of accuracy: incremental_ranked_k4 over HTTP (state sent back each call) used exactly the same prompt tokens as until_ranked_k4 in one call (9802 mean), +5% wall time is within noise.

## 2026-12-07 05:53 UTC

artifacts/results.json is part B only (both parts' files had the same name; the recorder kept the later one). Part A's rows are in artifacts/qwen05-combined.json, except its two cut until_ranked_k4 rows (q1, q2: exhausted, 6 cycles, not correct), which part B re-ran.
