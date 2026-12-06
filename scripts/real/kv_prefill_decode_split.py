"""Split long-prompt time into prefill (ttft) and decode per token for f32/f16/int8c KV (scratch probe)."""
import json, sys, importlib.util, statistics
spec = importlib.util.spec_from_file_location("kvt", "tests/real/runtime/test_kv_store_real.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
for mid in ("qwen2.5-0.5b-instruct", "smollm2-135m-instruct"):
    nx = m.compile_model(mid)
    p = m.LONG_PROMPTS[0]
    for store in ("f32", "f16", "int8c", "f32", "f16", "int8c"):
        r = m.run(nx, p, store)
        dec = (r["total_ms"] - r["ttft_ms"]) / max(1, r["generated_tokens"] - 1)
        print(json.dumps({"model": mid, "store": store, "prompt_tokens": r["prompt_tokens"],
                          "ttft_ms": round(r["ttft_ms"]), "decode_ms_per_tok": round(dec, 2)}), flush=True)
