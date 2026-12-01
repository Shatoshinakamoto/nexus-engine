# Notes for 2026-12-01_105434Z_runtime-diffusion_169dfa6

## 2026-12-01 11:03 UTC

The tree under test was commit 169dfa6 plus the uncommitted NRT-7 route wiring (image_produce.rs backend choice, server.rs fields, image_diffusion_sd.rs); that work is committed right after this run in the NRT-7 commit on branch claude/project-thread-hn5ooy. Real SD 2.1-base weights; a test-only allow-all image classifier stood in for the classifier model. The 12-step guided DDIM render took 313 s.
