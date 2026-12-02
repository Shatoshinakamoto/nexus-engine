# Notes for 2026-12-02_030144Z_runtime-qwen35-35b_6aac4f2

## 2026-12-02 03:16 UTC

Observations: (1) the thinking text ends '42.cw' just before </think>; '.cw' looks like a stray token, left for follow-up (greedy decoding, so not sampling noise; may be a quantisation effect or a numerical issue in the MoE / DeltaNet path at 35B). (2) The first build attempt on the PC crashed inside rustc with STATUS_ACCESS_VIOLATION (no compile error); an identical retry built cleanly. With the earlier bit flip on A:, this hints at memory or storage instability on the PC.
