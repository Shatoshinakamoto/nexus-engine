# Notes for 2026-12-12_132733Z_fourth-mode-caps_78b3f58

## 2026-12-12 13:27 UTC

The printed ms per frame (329, 24, 318, 2495) are not GPU times: at this commit the test timer also covers the CPU reference in a debug build. The GPU-call times measured at 001c0d2c1 with the same shader logic were 15.72, 4.48, 5.26 and 9.68 ms (run 2026-12-12_131236Z_gpu_001c0d2).
