# Notes for 2026-12-20_212500Z_nxdb42-vision-cache_80d6b24

## 2026-12-20 21:48 UTC

Verdict pass: SmolVLM-256M, 8 pictures x 2 questions: answers identical to the GGUF pair without NXDB; after a restart 8/8 second questions hit the on-disk NXDB cache (encoder 1,543 ms vs 0.4 ms per picture); 8 corrupted entries detected and re-encoded with the same answer; image lookup recall@1 8/8 f32 and int8; cache folder 0700; projector test still passes; Windows cross-check clean; 0 clippy findings.
