# Notes for 2026-12-07_213751Z_fourth-mode-caps_1e4cf3b

## 2026-12-07 21:40 UTC

Commit 1e4cf3b was rebased before push and landed as 742c2e5f; everything under crates/ is byte-identical between the two.

## 2026-12-07 21:40 UTC

Correction to the previous note: not all of crates/ is identical. Other threads' commits merged in the rebase changed 6 files (e.g. nexus-runtime neuro_trained_predictor.rs, tests/nns_tpred.rs). The files this run exercises (nexus-airlock, nexus-proxy, nexus-ollama safetensors_nx.rs / nxm_segment_crypto.rs / fourth mode tests, nexus-runtime fourth_mode*.rs and its fourth mode tests) are byte-identical between 1e4cf3b and 742c2e5f.
