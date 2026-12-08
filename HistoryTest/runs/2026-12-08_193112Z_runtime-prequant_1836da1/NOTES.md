# Notes for 2026-12-08_193112Z_runtime-prequant_1836da1

## 2026-12-08 19:32 UTC

An earlier unrecorded AWQ chat attempt the same day produced garbage: it ran a nexus-ollama binary that cargo had rebuilt during a deliberate wrong-nibble-order probe (cargo test rebuilds the bins). Not a decode fault; that attempt is invalid. MLX 4-bit answers 'Mercury' to the one-word planet question also when re-encoded at F16 and 'Jupiter' when asked openly; its decoded layers and embeddings match the BF16 original at 9-10% (normal for round-to-nearest 4-bit, group 64), so the miss is the 4-bit model's own answer. Gate is at least 2 of 3 per model.
