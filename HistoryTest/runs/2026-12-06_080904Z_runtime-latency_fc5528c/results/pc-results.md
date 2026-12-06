# LAT-12 PC run (as reported by the PC session, token_id arrays omitted; full JSON kept on the PC under A:\nexus-tests\lat\out)

Machine: AMD Ryzen 9 5900X (12 cores / 24 threads), 95.9 GB RAM, Windows 11 Pro, rustc 1.99.1. CPU only, nothing opened on screen.
Builds: base 6318e3e1 (3m09s), new fc5528c6 (3m01s), both clean. Medians of 3. new = spin pool default; new+rayon = NEXUS_MATVEC_POOL=rayon.

| | base | new | new + rayon |
|---|---|---|---|
| SmolLM2 135M decode short (tok/s) | 103.6 | 158.7 (1.53x) | 110.2 |
| SmolLM2 decode long | 37.1 | 80.3 (2.16x) | 60.4 |
| SmolLM2 sampled | 85.2 | 136.2 (1.60x) | 103.1 |
| SmolLM2 prefill 70 / 534 / 1578 tok (ms) | 270 / 2723 / 13952 | 110 / 1089 / 3740 (3.7x) | 139 / 1342 / 5572 |
| Qwen2.5 0.5B decode short | 38.6 | 52.1 (1.35x) | 42.6 |
| Qwen decode long | 24.9 | 43.1 (1.73x) | 35.4 |
| Qwen sampled | 30.8 | 48.3 (1.57x) | 37.7 |
| Qwen prefill 67 / 515 / 1579 tok (ms) | 350 / 3306 / 15986 | 283 / 2273 / 6995 (2.3x) | 310 / 2690 / 8824 |
| Pool dispatch, 0 / 20 / 200 us gap (us) | 9.5 / 35.4 / 42.5 | 2.3 / 1.5 / 1.9 | - |

Token ids identical in every greedy and sampled row across base, new and new+rayon; tokenizer FNV identical
(SmolLM2 ee24a515e4524b2d, Qwen b7ef2ef19cb95f38). Caveat: base SmolLM2 overlapped with read-only source audits, so it may read slightly low.

Unit tests (new, cargo test --release -p nexus-runtime -p nexus-ternary-kernels --lib):
test result: ok. 916 passed; 0 failed; 4 ignored
test result: ok. 52 passed; 0 failed; 1 ignored

## Raw (as reported)
base-pool: from_worker=false gap 0/20/200 -> 9.4941/35.4274/42.5239 us; from_worker=true -> 4.96395/33.52825/45.0079 us
new-pool: from_worker=false -> 2.28415/1.5453/1.86365 us; from_worker=true -> 1.80185/1.72355/1.7567 us
base-smollm2: load_ms 396.7; tokenize 4641 tok 11.03 ms; prefill 70:269.7 [428.0,263.5,269.7] 534:2723.2 [2757.2,2671.3,2723.2] 1578:13951.5 [13957.2,13951.5,13914.0]; decode_short 103.59 [103.81,103.59,102.47]; decode_long 37.12 [37.27,37.12,36.87]; sampled 85.21 [85.21,85.44,84.10]
new-smollm2: load_ms 268.5; tokenize 7.43; prefill 110.3 [137.0,110.3,107.5] 1089.1 [1128.4,1071.8,1089.1] 3739.7 [3747.5,3723.9,3739.7]; decode_short 158.67 [158.77,143.84,158.67]; decode_long 80.30 [78.05,82.48,80.30]; sampled 136.19 [131.04,136.29,136.19]
newrayon-smollm2: load_ms 146.1; tokenize 7.71; prefill 138.8 1342.0 5572.4; decode_short 110.24; decode_long 60.44; sampled 103.10
base-qwen: load_ms 292.0; tokenize 4481 tok 11.95 ms; prefill 67:350.3 515:3305.8 1579:15986.2; decode_short 38.62 [36.69,38.62,40.60]; decode_long 24.92; sampled 30.78
new-qwen: load_ms 294.3; tokenize 9.77; prefill 282.8 2272.8 6994.9 [7475.8,6994.9,6912.4]; decode_short 52.11; decode_long 43.10; sampled 48.33
newrayon-qwen: load_ms 314.8; tokenize 9.50; prefill 309.9 2690.1 8824.1; decode_short 42.60; decode_long 35.39; sampled 37.67
