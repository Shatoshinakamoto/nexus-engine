# Notes for 2026-12-20_122239Z_runtime-nxdb50-projector_bd7480c

## 2026-12-20 12:39 UTC

NXDB-50 projectors: nexus-ollama lib 192, nexus-runtime lib 1481 (incl. new projector_folder link test), convert HTTP 3/3, families 5/5, real SmolVLM-256M Q8_0 + f16 mmproj (Apache-2.0, sha256 2a31195d.../0802360a...) from an NXDB folder with projector/: same vision spec, 471 tensors (198 vision) byte-identical, text logits bit-identical, same greedy picture answer; text-only without projector/. 0 clippy findings in changed files; claude-rust-core 621. Verdict: pass.
