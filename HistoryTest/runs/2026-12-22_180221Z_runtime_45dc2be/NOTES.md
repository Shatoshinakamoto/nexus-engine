# Notes for 2026-12-22_180221Z_runtime_45dc2be

## 2026-12-22 18:06 UTC

16 of the 20 pairs passed. The other four are one adapter that is published as GGUF files: the script gave the test its folder instead of the file, so the test refused it (bad_adapter_config:json) before anything was compared. This was a mistake in the script, not in the program. The corrected script ran these four in 2026-12-22_180608Z_runtime_45dc2be and all four passed. Where a merged model exists (two pairs for Qwen2.5 0.5B, four here for SmolLM2 135M), the scores differ from it by at most 0.00001 with the adapter.
