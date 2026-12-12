"""Float64 reference for the Ministral 3 (`mistral3`) text model (PRC-18b): Hugging Face transformers'
Ministral3DecoderLayer / Ministral3RMSNorm modules in float64, streamed one layer at a time, on the weights of a llama.cpp
GGUF (Q8_0 blocks dequantised by gguf-py; q / k turned back from llama.cpp's adjacent-pair rotary rows to Hugging
Face's split-half rows), with YaRN cos/sin from Hugging Face's `_compute_yarn_parameters` formulas evaluated in float64
and Hugging Face's Llama-4 attention temperature (applied inside Ministral3Attention from position_ids).
Two cases: the chat prompt at positions 0.., and the same ids at positions SHIFT.. (SHIFT = the YaRN original context,
so every query is scaled by 1 + 0.1 ln 2).
Writes ids, last-position logits and the per-position argmax of each case as JSON.
Usage: python -I ministral3_ref.py <gguf-py dir> <model.gguf> <hf dir> <out.json>. Local files only."""
import json, math, sys
sys.path.insert(0, sys.argv[1])
import numpy as np, torch
from gguf import GGUFReader
from gguf.quants import dequantize
from transformers import AutoTokenizer
from transformers.models.ministral3.configuration_ministral3 import Ministral3Config
from transformers.models.ministral3.modeling_ministral3 import Ministral3DecoderLayer, Ministral3RMSNorm

gguf_path, hf_dir, out = sys.argv[2], sys.argv[3], sys.argv[4]
tc = json.load(open(f"{hf_dir}/config.json"))["text_config"]
cfg = Ministral3Config(**{k: v for k, v in tc.items() if k != "model_type"})
cfg._attn_implementation = "eager"
tok = AutoTokenizer.from_pretrained(hf_dir, fix_mistral_regex=True)
chat = [{"role": "system", "content": "Answer briefly."}, {"role": "user", "content": "What is the capital of France?"}]
text = tok.apply_chat_template(chat, tokenize=False)
ids = tok(text, add_special_tokens=False)["input_ids"]

r = GGUFReader(gguf_path)
T = {t.name: t for t in r.tensors}
def arr(name):
    t = T[name]
    a = dequantize(t.data, t.tensor_type).astype(np.float64)
    return a.reshape([int(x) for x in reversed(t.shape)])
def unpermute(w, heads):
    d1, d2 = w.shape
    return w.reshape(heads, d1 // heads // 2, 2, d2).transpose(0, 2, 1, 3).reshape(d1, d2)

# YaRN inverse frequencies, Hugging Face formulas (truncate = True) in float64.
rp = cfg.rope_parameters
dim, base, factor = cfg.head_dim, rp["rope_theta"], rp["factor"]
orig = rp["original_max_position_embeddings"]
def corr_dim(rot): return (dim * math.log(orig / (rot * 2 * math.pi))) / (2 * math.log(base))
low, high = max(math.floor(corr_dim(rp["beta_fast"])), 0), min(math.ceil(corr_dim(rp["beta_slow"])), dim - 1)
if low == high: high += 0.001
pos_freqs = base ** (np.arange(0, dim, 2, dtype=np.float64) / dim)
ramp = np.clip((np.arange(dim // 2, dtype=np.float64) - low) / (high - low), 0, 1)
extra = 1 - ramp
inv = (1.0 / (factor * pos_freqs)) * (1 - extra) + (1.0 / pos_freqs) * extra
def ymscale(s, m): return 1.0 if s <= 1 else 0.1 * m * math.log(s) + 1.0
attn_factor = ymscale(factor, rp["mscale"]) / ymscale(factor, rp["mscale_all_dim"])

emb = arr("token_embd.weight")
def run(shift):
    n = len(ids)
    pos = torch.arange(n, dtype=torch.long)[None] + shift
    ang = (np.arange(n, dtype=np.float64) + shift)[:, None] * inv[None]
    e = np.concatenate([ang, ang], axis=-1)
    cos = torch.from_numpy(np.cos(e) * attn_factor)[None]
    sin = torch.from_numpy(np.sin(e) * attn_factor)[None]
    mask = torch.full((n, n), float("-inf"), dtype=torch.float64).triu(1)[None, None]
    x = torch.from_numpy(emb[ids])[None]
    for i in range(cfg.num_hidden_layers):
        L = Ministral3DecoderLayer(cfg, i).double().eval()
        b = f"blk.{i}."
        sd = {"input_layernorm.weight": arr(b + "attn_norm.weight"), "post_attention_layernorm.weight": arr(b + "ffn_norm.weight"),
              "self_attn.q_proj.weight": unpermute(arr(b + "attn_q.weight"), cfg.num_attention_heads),
              "self_attn.k_proj.weight": unpermute(arr(b + "attn_k.weight"), cfg.num_key_value_heads),
              "self_attn.v_proj.weight": arr(b + "attn_v.weight"), "self_attn.o_proj.weight": arr(b + "attn_output.weight"),
              "mlp.gate_proj.weight": arr(b + "ffn_gate.weight"), "mlp.up_proj.weight": arr(b + "ffn_up.weight"),
              "mlp.down_proj.weight": arr(b + "ffn_down.weight")}
        L.load_state_dict({k: torch.from_numpy(np.ascontiguousarray(v)) for k, v in sd.items()}, strict=True)
        with torch.no_grad():
            x = L(x, attention_mask=mask, position_ids=pos, position_embeddings=(cos, sin))
        del L
    norm = Ministral3RMSNorm(cfg.hidden_size, eps=cfg.rms_norm_eps).double()
    norm.weight.data = torch.from_numpy(arr("output_norm.weight"))
    with torch.no_grad():
        h = norm(x)[0].numpy()
    out_w = arr("output.weight") if "output.weight" in T else emb
    logits = h @ out_w.T
    return {"shift": shift, "last_logits": [float(f"{v:.7g}") for v in logits[-1]], "argmax": logits.argmax(-1).tolist()}

cases = [run(0), run(orig)]
json.dump({"ids": ids, "system": chat[0]["content"], "question": chat[1]["content"], "cases": cases}, open(out, "w"))
for c in cases:
    print("shift", c["shift"], "ids", len(ids), "last argmax", c["argmax"][-1], tok.decode([c["argmax"][-1]]))
