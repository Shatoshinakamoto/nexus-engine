**Results of the earlier run on 9966fb57.** It finished: started 2026-11-29T20:41:44Z, took 178 min and exited 1. Summary line: {"summary": "live_local_models", "checks": 113, "failed": 46, "findings": 0}.
    
    The main problem is that A: ran out of space partway through. 22 conversions failed with "io error: There is not enough space on the disk. (os error 112)", and the fuse failed with "output write failed". At fuse time the runtime reported disk_mb 19796; A: has about 1 TB free now, so something else was probably using the space during the run. Those 22 results don't tell us anything about the models.
    
    The full JSON lines (182) are too large for one message. I kept them at A:\nexus-tests\run3-stdout.txt. Below is one line per model with its final result. Paths are replaced with &lt;path&gt;, and "e.g. [...]" lists are shortened.
    
    Passed (convert, then chat):
    - C02 deepseek-coder-7b (hf LoneStriker): 27.1s " Paris\ntranslator:\n\n\n…" (rambles on)
    - C07 (blob named qwen3-embedding): 26.4s, chat output is garbage ("しISC failed …")
    - C14 codellama:13b-instruct: 631.0s " Paris\nUser: What is the capital of Fran…"
    - C15, C16 codestral: 245.5s and 508.1s " Paris\nUser: What is the largest planet…"
    - C18 deepseek-r1:7b: 65.1s " The capital of France is Paris.…"
    - C20 embeddinggemma: 5.7s, chat output is garbage ("&lt;unused5040&gt;…goog…")
    
    Convert failed, "source has layer tensors the native graph does not implement":
    - lfm2.5-2.6b, lfm3, LFM2.5-1.2B (C03, C34, C56): blk.0.shortconv.*
    - flash-onyx-2.3:12b, gemma4-uncensored:12b and :latest, **gemma4:12b** (C05, C09, C10, C25): blk.N.layer_output_scale.weight
    - embeddinggemma-2 (C21, C22): layer_output_scale, inp_gate, proj, post_norm
    - gemma3:12b (C23), qwen3-vl (C46): vision tensors v.blk.0.attn_k.bias …
    - ministral-3:14b (C37): v.blk.0.attn_k.weight …
    - deepseek-coder-v2:16b (C17): attn_kv_a_norm, attn_kv_a_mqa, attn_kv_b, ffn_*_shexp (MLA/MoE)
    - gpt-oss (C27, C28): attn_out.bias, attn_sinks
    - granite-code (C29): ffn_down.bias, ffn_gate.bias, ffn_up.bias
    - laya (C33): blk.28.ffn_up.bias, ffn_down.bias, attn_norm.bias …
    - granite-embedding, nomic-embed-text-v2-moe, snowflake-arctic-embed2, snowflake l and both m files (C30, C39, C47, C48, C52, C53): attn_output_norm.bias, ffn_up.bias … (BERT-style)
    
    Convert failed for other reasons:
    - qwen3.5-rana and clef-flash (C06, C13): "fused &lt;path&gt; tensor 'blk.0.attn_qkv.weight' has shape [8192, 4096]; the declared heads need 6144 rows (4096 + 2 x 1024)"
    - **granite-4.0-h-tiny** (C68): "unsupported: architecture 'granitehybrid' (Granite 4 hybrid) is not supported yet: Mamba-2 layers, per-layer KV-head counts and shared experts are not implemented by the native graph"
    
    Out of disk (os error 112), no model result:
    - C31 **granite4:3b**, C32 hermes3:8b, C35 llama3.1, C36 llama3.2:1b, C38 mistral, C40 qwen2.5:14b, C41 qwen2.5:3b, C42 qwen2.5-coder:7b, C44 and C45 qwen3-embedding
    - C51 Qwen3-4B-Hivemind, C55 **GLM-4.6V-Flash**, C57 Ministral-3-3B, C58 Phi-4-mini-reasoning, C59 Phi-4-reasoning-plus, C60 Qwen2.5-Coder-14B, C63 gemma-3-12b, C64 gemma-3-4b, C67 gpt-oss-20b
    - F01 fuse llama3.1 + hermes3: the job was accepted (202), then failed after 73.4s with "output write failed"
    
    