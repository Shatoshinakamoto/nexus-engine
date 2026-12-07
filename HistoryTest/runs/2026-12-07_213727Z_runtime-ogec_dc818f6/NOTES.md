# Notes for 2026-12-07_213727Z_runtime-ogec_dc818f6

## 2026-12-07 21:38 UTC

The 3 failures (deepseek-v2-lite-chat-gguf licence, a pytorch_model.bin entry, gemma-3-270m-it-gguf in arch-families) are pre-existing on main dc818f6 without the mimi change (same 3 failed / 6 passed in a clean worktree of HEAD). The new mimi entry (cc-by-4.0, allow-listed, safetensors) passes every check. Reported to the coordinator.
