Source `qwen2.5-0.5b-instruct-q8_0.gguf`, perplexity over the first 512 tokens of `eval-ljspeech-lj001.txt`, decode tok/s = median of 3 greedy runs of 128 tokens (TTFT excluded).

| Variant | Size (MB) | Mean weight cosine | Mean MSE | Perplexity | Delta vs source | Decode tok/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| source GGUF | 676 | - | - | 22.427 | +0.00% | 33.9 |
| q8_0 | 674 | 1.0000 | 0 | 22.427 | +0.00% | 34.9 |
| q4_0 | 750 | 0.9972 | 2.76e-06 | 25.033 | +11.62% | 32.2 |
| ternary-hybrid | 649 | 0.9128 | 9.29e-05 | 1085088.096 | +4838124.39% | 35.8 |
| ternary-all | 181 | 0.9120 | 9.33e-05 | 22567.150 | +100523.11% | 40.3 |
