# Notes for 2026-11-30_211823Z_runtime-deepseek-train_dac2058

## 2026-11-30 22:07 UTC

Analysis: training itself worked (16 swept steps, 2736 s, loss 2.62 -> 0.0008, held-out loss before 2.79) but lr 1e-3 overfitted and the finished adapter changed some weight by more than the verifier's 5 % relative-norm cap, so train-lora refused to write it (norm_too_large) and no inference checks ran. The cap is a safety control and stays. Next run: lr 5e-4 and 10 steps (the Qwen 2.5 runs used 5e-4).
