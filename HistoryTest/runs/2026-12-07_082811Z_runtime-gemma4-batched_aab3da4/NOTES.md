# Notes for 2026-12-07_082811Z_runtime-gemma4-batched_aab3da4

## 2026-12-07 08:29 UTC

Analysis: layer_profile's dense_ffn_s counts the token path only, so it does not grow during the batched passes; their FFN time is the unlabeled rest. On this Q4_0 file the batched FFN costs about the same as the token path because matvec_tensor_batch has a multi-item kernel for Q8_0 only (Q4_0 rows are re-read from cache per item). Logits stay bit-identical; the win is 5-20% here (11% on the 1,999-token sweep cycle, run 080600Z). A Q4_0 multi-item kernel is the missing piece.
