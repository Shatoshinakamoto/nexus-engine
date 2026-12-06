# LAT round 2 cloud A/B (4 vCPU, same build, env switches, interleaved)

## Matvec threshold sweep (NEXUS_MATVEC_PARALLEL_MIN_ELEMS), 64-token greedy decode, median of 3 per run

| model | setting | median tok/s | runs |
|---|---|---|---|
| SmolLM2- | 131072 | 75.4 | 64.3, 65.8, 75.4, 75.5, 86.5 |
| SmolLM2- | 32768 | 82.2 | 60.6, 82.2, 80.2, 104.0, 94.3 |
| SmolLM2- | 524288 | 48.6 | 47.8, 48.4, 48.6, 51.6, 55.7 |
| qwen2.5- | 131072 | 17.5 | 17.4, 17.4, 17.5, 17.7, 17.6 |
| qwen2.5- | 32768 | 17.9 | 17.9, 17.8, 17.9, 18.1, 18.0 |
| qwen2.5- | 524288 | 17.7 | 17.7, 17.3, 17.9, 17.7, 18.1 |

Token hashes per model: {'SmolLM2-': ['6568585860019fda'], 'qwen2.5-': ['e6f69d7cde8572e3']} (one hash per model = identical tokens)

## Old 524288 vs new default (32768 + inline fallback)

| model | setting | median tok/s | runs |
|---|---|---|---|
| SmolL | new | 75.2 | 73.7, 76.7, 72.8, 77.6 |
| SmolL | old | 44.0 | 44.1, 44.8, 43.9, 42.3 |
| qwen2 | new | 17.5 | 17.9, 17.6, 16.8, 17.5 |
| qwen2 | old | 17.5 | 17.6, 17.3, 17.2, 17.7 |

Token hashes per model: {'SmolL': ['6568585860019fda'], 'qwen2': ['e6f69d7cde8572e3']} (one hash per model = identical tokens)

## Grouped projections off (g0) vs on (g1)

| model | setting | median tok/s | runs |
|---|---|---|---|
| SmolL | g0 | 87.9 | 76.5, 76.6, 106.8, 87.9, 91.4 |
| SmolL | g1 | 87.8 | 68.5, 78.2, 103.8, 101.7, 87.8 |
| qwen2 | g0 | 17.9 | 17.9, 17.8, 17.9, 18.1, 17.6 |
| qwen2 | g1 | 18.0 | 17.9, 18.2, 17.9, 18.0, 18.0 |

Token hashes per model: {'SmolL': ['6568585860019fda'], 'qwen2': ['e6f69d7cde8572e3']} (one hash per model = identical tokens)

## Attention threshold (NEXUS_ATTN_PARALLEL_MIN_WORK), full lab, 2 runs each

- SmolL attn16384: decode_short [75.4, 74.7]; decode_long [49.2, 49.9]; sampled [81.9, 58.5]; prefill 70 tok ms [267, 225]; prefill 534 tok ms [2124, 1975]; prefill 1578 tok ms [8350, 8232]
- SmolL attn262144: decode_short [67.1, 103.5]; decode_long [37.7, 48.3]; sampled [56.9, 83.3]; prefill 70 tok ms [241, 262]; prefill 534 tok ms [2492, 2397]; prefill 1578 tok ms [9640, 8765]
- SmolL attn65536: decode_short [59.5, 85.0]; decode_long [40.1, 49.9]; sampled [58.5, 86.4]; prefill 70 tok ms [248, 243]; prefill 534 tok ms [2181, 2028]; prefill 1578 tok ms [8988, 8036]
- qwen2 attn16384: decode_short [18.1, 17.6]; decode_long [17.9, 17.3]; sampled [17.3, 17.1]; prefill 67 tok ms [640, 665]; prefill 515 tok ms [5122, 5160]; prefill 1579 tok ms [17729, 17052]
- qwen2 attn262144: decode_short [17.9, 17.8]; decode_long [16.0, 17.7]; sampled [16.2, 17.3]; prefill 67 tok ms [784, 689]; prefill 515 tok ms [5980, 5362]; prefill 1579 tok ms [21245, 17708]
- qwen2 attn65536: decode_short [17.7, 17.6]; decode_long [16.9, 17.1]; sampled [16.6, 16.9]; prefill 67 tok ms [720, 673]; prefill 515 tok ms [5136, 5116]; prefill 1579 tok ms [18585, 17150]
