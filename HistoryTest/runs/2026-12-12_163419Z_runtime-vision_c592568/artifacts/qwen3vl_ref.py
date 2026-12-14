"""Float64 reference for the Qwen3-VL vision tower and prompt (PRC-18): Hugging Face transformers' Qwen3VLProcessor
(prompt ids, pixel patches) and Qwen3VLVisionModel (learned + rotary positions, DeepStack mergers) with the weights of
a llama.cpp mmproj GGUF (Q8_0 blocks dequantised by gguf-py), on one PNG that is a smart_resize fixed point.
Writes prompt ids, the merged soft tokens, the DeepStack token lists and the grid as JSON.
Usage: python -I qwen3vl_ref.py <gguf-py dir> <mmproj.gguf> <hf dir> <picture.png> <out.json>. Local files only."""
import json, sys
sys.path.insert(0, sys.argv[1])
import numpy as np, torch
from PIL import Image
from gguf import GGUFReader
from gguf.quants import dequantize
from transformers import AutoProcessor
from transformers.models.qwen3_vl.configuration_qwen3_vl import Qwen3VLConfig
from transformers.models.qwen3_vl.modeling_qwen3_vl import Qwen3VLVisionModel

mm_path, hf_dir, pic, out = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
proc = AutoProcessor.from_pretrained(hf_dir)
msgs = [{"role": "user", "content": [{"type": "image"}, {"type": "text", "text": "Name each shape in this picture with its colour."}]}]
text = proc.apply_chat_template(msgs, add_generation_prompt=True, tokenize=False)
img = Image.open(pic).convert("RGB")
inp = proc(text=[text], images=[img], return_tensors="pt")
ids = inp["input_ids"][0].tolist()
pix = inp["pixel_values"].double()
thw = inp["image_grid_thw"]

cfg = Qwen3VLConfig.from_pretrained(hf_dir).vision_config
cfg._attn_implementation = "eager"
model = Qwen3VLVisionModel(cfg).double().eval()
r = GGUFReader(mm_path)
T = {t.name: t for t in r.tensors}
def arr(name):
    t = T[name]
    a = dequantize(t.data, t.tensor_type).astype(np.float64)
    return a.reshape([int(x) for x in reversed(t.shape)])
sd = {"patch_embed.proj.weight": np.stack([arr("v.patch_embd.weight"), arr("v.patch_embd.weight.1")], axis=2),
      "patch_embed.proj.bias": arr("v.patch_embd.bias"), "pos_embed.weight": arr("v.position_embd.weight"),
      "merger.norm.weight": arr("v.post_ln.weight"), "merger.norm.bias": arr("v.post_ln.bias"),
      "merger.linear_fc1.weight": arr("mm.0.weight"), "merger.linear_fc1.bias": arr("mm.0.bias"),
      "merger.linear_fc2.weight": arr("mm.2.weight"), "merger.linear_fc2.bias": arr("mm.2.bias")}
for i in range(cfg.depth):
    b = f"v.blk.{i}."; o = f"blocks.{i}."
    for x, y in (("ln1", "norm1"), ("ln2", "norm2")):
        sd[o + y + ".weight"] = arr(b + x + ".weight"); sd[o + y + ".bias"] = arr(b + x + ".bias")
    sd[o + "attn.qkv.weight"] = arr(b + "attn_qkv.weight"); sd[o + "attn.qkv.bias"] = arr(b + "attn_qkv.bias")
    sd[o + "attn.proj.weight"] = arr(b + "attn_out.weight"); sd[o + "attn.proj.bias"] = arr(b + "attn_out.bias")
    sd[o + "mlp.linear_fc1.weight"] = arr(b + "ffn_up.weight"); sd[o + "mlp.linear_fc1.bias"] = arr(b + "ffn_up.bias")
    sd[o + "mlp.linear_fc2.weight"] = arr(b + "ffn_down.weight"); sd[o + "mlp.linear_fc2.bias"] = arr(b + "ffn_down.bias")
for k, layer in enumerate(cfg.deepstack_visual_indexes):
    b = f"v.deepstack.{layer}."; o = f"deepstack_merger_list.{k}."
    sd[o + "norm.weight"] = arr(b + "norm.weight"); sd[o + "norm.bias"] = arr(b + "norm.bias")
    sd[o + "linear_fc1.weight"] = arr(b + "fc1.weight"); sd[o + "linear_fc1.bias"] = arr(b + "fc1.bias")
    sd[o + "linear_fc2.weight"] = arr(b + "fc2.weight"); sd[o + "linear_fc2.bias"] = arr(b + "fc2.bias")
missing, unexpected = model.load_state_dict({k: torch.from_numpy(np.ascontiguousarray(v)) for k, v in sd.items()}, strict=False)
assert not unexpected, unexpected
assert all("rotary" in m for m in missing), missing
with torch.no_grad():
    o = model(pix, grid_thw=thw)
emb = o.pooler_output if hasattr(o, "pooler_output") and o.pooler_output is not None else o[0]
deep = o.deepstack_features if hasattr(o, "deepstack_features") else o[1]
t, gh, gw = [int(x) for x in thw[0]]
json.dump({"ids": ids, "rows": gh // 2, "cols": gw // 2, "tokens": emb.tolist(), "deepstack": [d.tolist() for d in deep]},
          open(out, "w"))
print("ids", len(ids), "grid", gh // 2, gw // 2, "tokens", tuple(emb.shape), "deepstack", [tuple(d.shape) for d in deep])
