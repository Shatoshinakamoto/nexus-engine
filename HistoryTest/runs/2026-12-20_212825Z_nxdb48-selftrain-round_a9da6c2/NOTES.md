# Notes for 2026-12-20_212825Z_nxdb48-selftrain-round_a9da6c2

## 2026-12-20 21:38 UTC

Verdict fail (settings, not a product bug): lr 1e-3 x 60 steps of 4 rows drove the loss 1.353 -> 0.001 in 491 s, and the runtime's .nxu verifier refused the adapter with norm_too_large (the 5 % relative-norm cap working as designed). Next run lowers the learning rate.
