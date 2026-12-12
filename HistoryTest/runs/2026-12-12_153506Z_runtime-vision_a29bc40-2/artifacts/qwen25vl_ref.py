"""Float64 reference for the Qwen2.5-VL vision tower (PRC-18): Hugging Face transformers'
Qwen2_5_VisionTransformerPretrainedModel with the weights of a llama.cpp mmproj GGUF, on one PNG whose size is already
a smart_resize fixed point (so no resampling is involved). Writes the merged soft tokens as JSON.
Usage: python -I qwen25vl_ref.py <gguf-py dir> <mmproj.gguf> <picture.png> <out.json>. Reads local files only."""
import json, sys
sys.path.insert(0, sys.argv[1])
import numpy as np, torch
from PIL import Image
from gguf import GGUFReader
from transformers.models.qwen2_5_vl.configuration_qwen2_5_vl import Qwen2_5_VLVisionConfig
from transformers.models.qwen2_5_vl.modeling_qwen2_5_vl import Qwen2_5_VisionTransformerPretrainedModel

mm_path, pic, out = sys.argv[2], sys.argv[3], sys.argv[4]
r = GGUFReader(mm_path)
def meta(k):
    f = r.fields[k]
    v = f.parts[f.data[0]]
    return v.tolist() if len(f.data) == 1 and v.size == 1 else [f.parts[i].tolist() for i in f.data]
def scalar(k):
    v = meta(k); return v[0] if isinstance(v, list) else v
T = {t.name: t for t in r.tensors}
def arr(name):
    t = T[name]
    a = np.array(t.data, dtype=np.float64)
    return a.reshape([int(x) for x in reversed(t.shape)])  # GGUF lists dims innermost first
h = int(scalar("clip.vision.embedding_length")); depth = int(scalar("clip.vision.block_count"))
heads = int(scalar("clip.vision.attention.head_count")); p = int(scalar("clip.vision.patch_size"))
nwa = int(scalar("clip.vision.n_wa_pattern")); eps = float(scalar("clip.vision.attention.layer_norm_epsilon"))
proj = int(scalar("clip.vision.projection_dim"))
mean = np.array(meta("clip.vision.image_mean"), dtype=np.float64).reshape(-1)
std = np.array(meta("clip.vision.image_std"), dtype=np.float64).reshape(-1)
ff = arr("v.blk.0.ffn_up.weight").shape[0]
cfg = Qwen2_5_VLVisionConfig(depth=depth, hidden_size=h, intermediate_size=ff, num_heads=heads, in_channels=3,
                             patch_size=p, spatial_merge_size=2, temporal_patch_size=2, window_size=112,
                             fullatt_block_indexes=[i for i in range(depth) if (i + 1) % nwa == 0],
                             out_hidden_size=proj, hidden_act="silu")
cfg._attn_implementation = "eager"
model = Qwen2_5_VisionTransformerPretrainedModel(cfg).double().eval()
sd = {}
sd["patch_embed.proj.weight"] = np.stack([arr("v.patch_embd.weight"), arr("v.patch_embd.weight.1")], axis=2)
for i in range(depth):
    b = f"v.blk.{i}."
    sd[f"blocks.{i}.norm1.weight"] = arr(b + "ln1.weight"); sd[f"blocks.{i}.norm2.weight"] = arr(b + "ln2.weight")
    sd[f"blocks.{i}.attn.qkv.weight"] = np.concatenate([arr(b + f"attn_{x}.weight") for x in "qkv"], 0)
    sd[f"blocks.{i}.attn.qkv.bias"] = np.concatenate([arr(b + f"attn_{x}.bias") for x in "qkv"], 0)
    sd[f"blocks.{i}.attn.proj.weight"] = arr(b + "attn_out.weight"); sd[f"blocks.{i}.attn.proj.bias"] = arr(b + "attn_out.bias")
    for g, n in (("gate", "gate_proj"), ("up", "up_proj"), ("down", "down_proj")):
        sd[f"blocks.{i}.mlp.{n}.weight"] = arr(b + f"ffn_{g}.weight"); sd[f"blocks.{i}.mlp.{n}.bias"] = arr(b + f"ffn_{g}.bias")
sd["merger.ln_q.weight"] = arr("v.post_ln.weight")
sd["merger.mlp.0.weight"] = arr("mm.0.weight"); sd["merger.mlp.0.bias"] = arr("mm.0.bias")
sd["merger.mlp.2.weight"] = arr("mm.2.weight"); sd["merger.mlp.2.bias"] = arr("mm.2.bias")
missing, unexpected = model.load_state_dict({k: torch.from_numpy(np.ascontiguousarray(v)) for k, v in sd.items()}, strict=False)
assert not unexpected, unexpected
assert all("rotary" in m for m in missing), missing
for blk in model.blocks:
    blk.norm1.variance_epsilon = eps; blk.norm2.variance_epsilon = eps
model.merger.ln_q.variance_epsilon = eps

img = np.asarray(Image.open(pic).convert("RGB"), dtype=np.float64)
H, W = img.shape[:2]
assert H % (2 * p) == 0 and W % (2 * p) == 0, "picture must be a multiple of 28 pixels"
x = (img / 255.0 - mean) / std                      # [H, W, 3]
gh, gw = H // p, W // p
x = x.transpose(2, 0, 1)                             # [3, H, W]
x = np.stack([x, x], 0)                              # [T=2, 3, H, W] (a still picture is two equal frames)
x = x.reshape(1, 2, 3, gh // 2, 2, p, gw // 2, 2, p)  # (grid_t, T, C, gh/m, m, p, gw/m, m, p)
x = x.transpose(0, 3, 6, 4, 7, 2, 1, 5, 8)           # (grid_t, gh/m, gw/m, m, m, C, T, p, p)
x = x.reshape(gh * gw, 3 * 2 * p * p)
with torch.no_grad():
    y = model(torch.from_numpy(x), grid_thw=torch.tensor([[1, gh, gw]]))
y = (y.pooler_output if hasattr(y, "pooler_output") else y).numpy()
json.dump({"rows": gh // 2, "cols": gw // 2, "tokens": y.tolist()}, open(out, "w"))
print("ref tokens", y.shape, "abs max", float(np.abs(y).max()))
