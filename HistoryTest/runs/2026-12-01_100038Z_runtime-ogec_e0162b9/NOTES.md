# Notes for 2026-12-01_100038Z_runtime-ogec_e0162b9

## 2026-12-01 10:34 UTC

Negative result: Q8_0 on every decoder linear layer (including the 9 output heads) makes each decoder step faster (first 20-frame chunk after 1.0 s instead of 2.8-3.0 s with f32) but breaks the model's stopping: for sentence 1 one codebook ended early and the others never emitted the end token, so generation ran to the 30 s step cap and kept only 0.24 s of audio ('of'); sentence 0 lost words (WER 1.17) and sentence 2 lost its last words (WER 0.33). Q8 with these settings is NOT usable; f32 stays the default. Next try: keep the output heads in f32.
