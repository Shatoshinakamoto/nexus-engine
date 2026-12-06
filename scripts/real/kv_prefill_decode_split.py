"""Split long-prompt time into prefill (time to first token) and decode ms/token for f32, f16 and int8c KV.

Purpose: find where compressed KV (`NEXUS_KV_DTYPE`) loses time against f32 (docs/features/kv-store.md).
Inputs: the compiled real models and long prompts of tests/real/runtime/test_kv_store_real.py ($NEXUS_REAL_MODELS,
release binaries). Output: one JSON line per run on stdout. Two runs per dtype to show noise.
Security: no shell; the runtime is started with an argument list by the test module (CWE-78); no network.
Run through scripts/history_test.py so the output is archived.
"""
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
