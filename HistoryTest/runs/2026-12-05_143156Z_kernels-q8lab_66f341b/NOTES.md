# Notes for 2026-12-05_143156Z_kernels-q8lab_66f341b

## 2026-12-05 14:32 UTC

Analysis: the shipped Q8_0 kernel streams 8.9-9.1 GB/s against a 35.7-39.0 GB/s probe (about 24 %), matching the eta of about 0.21 measured in real decode, so decode on this CPU is kernel-bound, not memory-bound. Variant A (vector accumulation, one horizontal sum per row; same accuracy, error 6.0e-7 vs 6.9e-7 of RMS) is 1.53-1.60x faster. Variant B (activations quantised to Q8 per 32, integer maddubs; error 8.4e-3 of RMS, the llama.cpp scheme) is 1.81-1.83x faster. Neither reaches bandwidth yet: f16 scale decode per block and no AVX-512 VNNI path remain. Synthetic weights; not an end-to-end tok/s claim.
