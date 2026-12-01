# Notes for 2026-12-01_094709Z_runtime-ogec_eae11a7

## 2026-12-01 09:56 UTC

Compared with 2026-12-01_035954Z_runtime-ogec_b7a33ae (same command, seed, sentences): every WAV has the same sample count and the files are byte-identical (checked with cmp on s1_whole.wav; the unit test live_fast_decoder_matches_candle_generate shows identical codes to candle's generate, greedy and sampled). Whole-clip time 1.10-1.20x faster (RTF 9.8-10.2 instead of 11.2-12.0), first chunk 2.8-3.0 s instead of 3.3-3.7 s at 20-frame chunks, cancel 1.14-1.31x faster. Smaller than the FLOP count suggested: the decoder step is limited by reading about 450 MB of f32 decoder weights per step, not by arithmetic, so the next step is 8-bit decoder weights.
