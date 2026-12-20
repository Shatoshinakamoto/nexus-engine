# Notes for 2026-12-20_213830Z_nxdb48-selftrain-round_a9da6c2

## 2026-12-20 21:46 UTC

Verdict fail (test expectation, not a product bug). The round itself worked: guards kept 8/8 taught facts and dropped 1 untaught; LoRA 40 steps x 4 rows (lr 3e-4) in 308 s, loss 1.353 -> 0.003; fact score 0/8 -> 8/8, paraphrases 0/8 -> 6/8, replay retention 8/8; adapter accepted by the .nxu norm cap. The parameter-cap check set the cap at base + 1.5 adapters, but a new generation replaces its category's active one, so base + 1 adapter fit and generation 2 was stored (correct per selftrain.rs). Test now sets the cap below base + one adapter; re-run as a new run.
