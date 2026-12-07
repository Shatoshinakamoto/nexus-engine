# Notes for 2026-12-07_075346Z_runtime-latency_793ad7a

## 2026-12-07 08:21 UTC

2026-12-07 analysis: 4 failures beyond the 2 known ones came from the first LC-40 build (prefix cache on in every engine): KV format switch reused old-format pages, tight batching budget hit its preemption limit, branch resume found the prefix cache had already covered it, and a pre-existing folder race in lat_prefill_logits. Fixed in f2a65688 (default moved to the HTTP server, not with batching; KV format switch clears the cache; per-call test folders). Re-run: 2026-12-07_081318Z_runtime-latency_f2a6568.
