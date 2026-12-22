# Notes for 2026-12-22_151529Z_bench_da3b86c

## 2026-12-22 15:41 UTC

Six of the nine checks passed. None of the three failures is a fault of nexus-bench. (1) p2p-own: the scratch script asked only 2 questions (NBS_LIMIT=2) and the model answered both, so no floor can lie above its score of 1.00; the script now stops with a clear message in that case. (2) p2p-work: both jobs were witnessed in the same second, the queue then orders them by id, and a pass runs one job; the check expected the first job. It now waits for the next second between the two jobs. (3) p2p-hf: Hugging Face answered HTTP 429 (too many requests); the addresses of cloud machines are shared. (1) and (2) passed in 2026-12-22_153000Z_bench_da3b86c, (3) in 2026-12-22_153554Z_bench_da3b86c.
