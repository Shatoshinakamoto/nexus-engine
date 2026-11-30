**Installed-model test on main 463b125d (PR 332) finished.** All 4 priority models now convert and answer "Paris", and the fuse passed. The run started 2026-11-30T05:51:30Z and took 290 min. The script exited 1 because of 22 failed checks: {"summary": "live_local_models", "checks": 137, "failed": 22, "findings": 0}. I left out Phi-4-reasoning-plus as you asked, by passing the LM Studio GGUFs with --convert/--name instead of --scan-lmstudio.
    
    **Priority models:**
    - granite4:3b (C47): converted 133.7s, chat 15.2s, "Paris"
    - granite-4.0-h-tiny (C20, the granitehybrid one): converted 234.6s, chat 38.3s, "Paris.\n\nParis is the capital and most populous…"
    - gemma4:12b (C41): converted 558.9s, chat 34.8s, "Paris". The gemma4-uncensored 12b and latest builds (C25, C26) also pass, and so does flash-onyx-2.3:12b (C65, 903.1s).
    - GLM-4.6V-Flash (C08): converted 320.2s, chat 22.8s, "Paris"
    
    **Fuse F01, llama3.1:latest + hermes3:8b:** completed in 394.8s with 292 tensors and mean_cosine_to_parents [0.99816, 0.99818]. Output published by hard-link as local-fuse-01.gguf. Converting the fused model to .nxm took 466.2s, and its chat answered "Paris." in 17.4s.
    
    **Listings:**
    - `nexus-ollama list` exited 0 with 45 local models.
    - On stderr, 10 models are kind "cloud". **gpt-oss:120b-cloud is now cloud** (fixed).
    - `--scan-ollama` no longer crashes, and it skipped the same 10 cloud models.
    - `list-lmstudio` exited 0 with 26 files.
    - Skipped for being over --max-gib 13: GPT-oss-20b-HERETIC 14.6, GPT-oss-36B 25.8 and 19.7, Devstral-Small-2 13.3 and 14.1, Qwen2.5-Coder-32B 18.5, Qwen3-Coder-Next 45.2, gpt-oss-120b 37.1 and 22.0, Qwen3.6-35B 20.6, clef 17.9, gemma3:27b 16.2, glm-4.7-flash 17.7, qwen3-coder:30b 17.3 (GiB).
    
    **Other passes:**
    | Check | Model | Convert | Chat | Answer |
    |---|---|---|---|---|
    | C04 | Qwen3-4B-Hivemind | 125.4s | 6.9s | "Paris" |
    | C10 | Ministral-3-3B | 107.5s | 5.7s | " Paris." |
    | C11 | Phi-4-mini-reasoning | 122.5s | 15.2s | "&lt;think&gt;…" |
    | C12 | Qwen2.5-Coder-14B | 494.7s | 29.0s | "Paris" |
    | C15 | gemma-3-12b | 592.6s | 27.5s | "Paris" |
    | C19 | gpt-oss-20b MXFP4 (LM Studio) | 1616.4s | 42.1s | "Paris" |
    | C22 | deepseek-coder-7b | 278.1s | 21.7s | " Paris\ntranslator:\n\n…" (rambles) |
    | C30 | codellama:13b | 765.9s | 102.3s | " Paris\nUser: …" (keeps going) |
    | C31 | codestral | 1569.2s | 75.8s | " Paris\nUser: …" (keeps going) |
    | C32 | codestral | 1676.7s | 68.6s | " Paris\nUser: …" (keeps going) |
    | C34 | deepseek-r1:7b | 303.0s | 23.9s | "The capital of France is Paris…" |
    | C48 | hermes3:8b | 461.2s | 17.9s | "Paris." |
    | C51 | llama3.1 | 696.9s | 14.1s | "Paris." |
    | C52 | llama3.2:1b | 39.8s | 2.6s | "Paris." |
    | C54 | mistral | 389.8s | 23.7s | " Paris.\n\nUser: …" |
    | C56 | qwen2.5:14b | 1032.9s | 29.4s | "Paris" |
    | C57 | qwen2.5:3b | 177.1s | 8.5s | "Paris" |
    | C58 | qwen2.5-coder:7b | 464.3s | 14.4s | "Paris" |
    
    These count as passes but the chat output is garbage, because they are embedding models with no chat head:
    - qwen3-embedding (C24, C60, C61): "しISC failed … 拍ally developer…"
    - embeddinggemma (C36): "&lt;unused5040&gt;…goog…"
    
    **Failures, with error text:**
    - **Regression, gemma-3-4b (C16):** it converted in 179.9s, then the chat returned 422 "Model container error: digest mismatch for lms-gemma-3-4b-it-GGUF-gemma-3-4b-it-Q4_-nxm.nxm:global_merkle_root: expected df54501dfde21237…, got 54a41784…". It passed on the 1277412 run. Several conversions were writing at the same time, so a concurrency bug is possible.
    - **New error, embeddinggemma-2 (C37, C38):** "invalid format: attention.head_count_kv differs between attention layers ([1, 2]); not supported". Before, the error was missing tensors.
    - qwen3.5-rana and clef-flash (C23, C29): "fused tensor 'blk.0.attn_qkv.weight' has shape [8192, 4096]; the declared heads need 6144 rows (4096 + 2 x 1024)"
    - Every other failure is "source has layer tensors the native graph does not implement (e.g. …); compiling would silently…":
      - snowflake-arctic-embed l and both m files, granite-embedding, nomic-embed-text-v2-moe, snowflake-arctic-embed2 (C01, C05, C06, C46, C55, C63): blk.0.attn_output_norm.bias … (BERT-style)
      - LFM2.5-1.2B, lfm3, lfm2.5-2.6b (C09, C50, C64): blk.0.shortconv.conv.weight …
      - deepseek-coder-v2:16b (C33): blk.0.attn_kv_a_norm.weight, attn_kv_a_mqa … (MLA)
      - gemma3:12b and qwen3-vl (C39, C62): v.blk.0.attn_k.bias … (vision tower inside the GGUF)
      - ministral-3:14b (C53): v.blk.0.attn_k.weight …
      - gpt-oss:latest (C43, C44): blk.0.attn_out.bias, attn_sinks …
      - granite-code (C45): blk.0.ffn_down.bias, ffn_gate.bias …
      - laya (C49): blk.28.ffn_up.bias …
    
    The LM Studio gpt-oss-20b MXFP4 file converts, but Ollama's gpt-oss blob doesn't (different tensor names).
    
    **Notes:**
    - Python's stdout is buffered when it goes to a file, so results arrived in bursts. A `-u` or `flush=True` in the script would make the progress lines live.
    - Another session's `nexus-runtime sweep` (under A:\nexus-tests\sweep) was running alongside part of this run.
    
    **Cleanup:** I removed the worktree A:\nexus-tests\wt-main and deleted A:\nexus-tests\out. A: now has 1,089 GiB free. I kept A:\nexus-tests\target. The raw JSON lines are in A:\nexus-tests\run4-stdout.txt (and run3-stdout.txt for the 9966fb57 run), and the listings are in A:\nexus-tests\ollama-list.json, ollama-unavailable.txt and lmstudio-list.json. Nothing on C: was written, nothing was installed, and no branch, commit or push was made in D:\Github\nexus-engine.
