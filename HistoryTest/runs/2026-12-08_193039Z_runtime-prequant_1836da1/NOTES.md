# Notes for 2026-12-08_193039Z_runtime-prequant_1836da1

## 2026-12-08 19:32 UTC

Discrimination probes (manual, same day, not separately archived): forcing GPTQ zero layout v2 (no +1) on the real GPTQ checkpoint raised layer-0 down_proj error from 14.8% to 45.2%; forcing AWQ nibble order to identity raised it from 11.4% (column-fitted) to 427%. AWQ raw error is high (22-51%) because AWQ folds per-input-channel scales into the weights and their inverse into the preceding norm / up_proj; the gate uses the column-fitted error, and o_proj (no fold under GQA) matches at 10-13% raw in all 24 layers. A numpy re-implementation of the AWQ decode equals the Rust decode bit for bit on layer-0 q_proj, and W_awq*ln_awq matches W*ln of the original within 9.8%.
