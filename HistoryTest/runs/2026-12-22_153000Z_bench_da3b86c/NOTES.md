# Notes for 2026-12-22_153000Z_bench_da3b86c

## 2026-12-22 15:41 UTC

p2p-own and p2p-work passed with the corrected scripts. p2p-hf got HTTP 429 from Hugging Face again. p2pbench gave the shard back at once, so waiting did not help; it now waits as long as the answer says (at most 5 minutes, twice). With that change the check passed in 2026-12-22_153554Z_bench_da3b86c.
