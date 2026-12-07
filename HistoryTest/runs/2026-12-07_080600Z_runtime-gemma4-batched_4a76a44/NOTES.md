# Notes for 2026-12-07_080600Z_runtime-gemma4-batched_4a76a44

## 2026-12-07 08:29 UTC

Result: one 1,999-token ranked sweep cycle took 300.6 / 308.5 s token by token and 274.3 / 273.6 s batched (about 11% faster), same reply ('8', ungrounded with 16 reply tokens) in both. Small because the E2B file is Q4_0 and only Q8_0 has a multi-item batched kernel (see run 082811Z).
