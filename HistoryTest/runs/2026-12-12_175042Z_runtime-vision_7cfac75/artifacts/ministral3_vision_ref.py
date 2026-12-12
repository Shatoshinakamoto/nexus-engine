"""Float64 reference for the Ministral 3 vision path (PRC-18b): Hugging Face transformers' PixtralProcessor (prompt
ids with [IMG] rows, [IMG_BREAK], [IMG_END]; pixels) and PixtralVisionModel + Mistral3MultiModalProjector (RMSNorm,
2 x 2 patch merger, Linear, GELU, Linear) in float64, with the weights of a llama.cpp `pixtral` mmproj GGUF (Q8_0
dequantised by gguf-py; vision q / k turned from adjacent-pair to split-half rotary rows), then the [IMG_BREAK]
vector after every row but the last, on a PNG whose sides are whole 28-pixel cells (no resize).
Usage: python -I ministral3_vision_ref.py <gguf-py dir> <mmproj.gguf> <hf dir> <picture.png> <out.json>."""
import json, sys
sys.path.insert(0, sys.argv[1])
import numpy as np, torch
from PIL import Image
from gguf import GGUFReader
from gguf.quants import dequantize
from transformers import AutoProcessor
from transformers.models.mistral3.configuration_mistral3 import Mistral3Config
from transformers.models.mistral3.modeling_mistral3 import Mistral3MultiModalProjector
from transformers.models.pixtral.modeling_pixtral import PixtralVisionModel

mm_path, hf_dir, pic, out = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
proc = AutoProcessor.from_pretrained(hf_dir, fix_mistral_regex=True)
SYSTEM, QUESTION = "Answer briefly.", "Name each shape in this picture with its colour."
msgs = [{"role": "system", "content": SYSTEM},
        {"role": "user", "content": [{"type": "image"}, {"type": "text", "text": QUESTION}]}]
text = proc.apply_chat_template(msgs, tokenize=False)
img = Image.open(pic).convert("RGB")
# The template already writes <s>; the processor must not add a second one.
inp = proc(text=[text], images=[img], return_tensors="pt", add_special_tokens=False)
ids = inp["input_ids"][0].tolist()
pix = inp["pixel_values"].double()
sizes = inp["image_sizes"]

cfg = Mistral3Config.from_pretrained(hf_dir)
cfg.vision_config._attn_implementation = "eager"
vis = PixtralVisionModel(cfg.vision_config).double().eval()
proj = Mistral3MultiModalProjector(cfg).double().eval()
r = GGUFReader(mm_path)
T = {t.name: t for t in r.tensors}
def arr(name):
    t = T[name]
    a = dequantize(t.data, t.tensor_type).astype(np.float64)
    return a.reshape([int(x) for x in reversed(t.shape)])
def permute(w, heads):
    d1, d2 = w.shape
    return w.reshape(heads, d1 // heads // 2, 2, d2).transpose(0, 2, 1, 3).reshape(d1, d2)
heads = cfg.vision_config.num_attention_heads
sd = {"patch_conv.weight": arr("v.patch_embd.weight"), "ln_pre.weight": arr("v.pre_ln.weight")}
for i in range(cfg.vision_config.num_hidden_layers):
    b = f"v.blk.{i}."; o = f"transformer.layers.{i}."
    sd[o + "attention_norm.weight"] = arr(b + "ln1.weight"); sd[o + "ffn_norm.weight"] = arr(b + "ln2.weight")
    sd[o + "attention.q_proj.weight"] = permute(arr(b + "attn_q.weight"), heads)
    sd[o + "attention.k_proj.weight"] = permute(arr(b + "attn_k.weight"), heads)
    sd[o + "attention.v_proj.weight"] = arr(b + "attn_v.weight"); sd[o + "attention.o_proj.weight"] = arr(b + "attn_out.weight")
    sd[o + "feed_forward.gate_proj.weight"] = arr(b + "ffn_gate.weight")
    sd[o + "feed_forward.up_proj.weight"] = arr(b + "ffn_up.weight")
    sd[o + "feed_forward.down_proj.weight"] = arr(b + "ffn_down.weight")
missing, unexpected = vis.load_state_dict({k: torch.from_numpy(np.ascontiguousarray(v)) for k, v in sd.items()}, strict=False)
assert not unexpected and all("rotary" in m for m in missing), (missing, unexpected)
psd = {"norm.weight": arr("mm.input_norm.weight"), "patch_merger.merging_layer.weight": arr("mm.patch_merger.weight"),
       "linear_1.weight": arr("mm.1.weight"), "linear_2.weight": arr("mm.2.weight")}
proj.load_state_dict({k: torch.from_numpy(np.ascontiguousarray(v)) for k, v in psd.items()}, strict=True)
with torch.no_grad():
    feats = vis(pix, image_sizes=sizes).last_hidden_state[0]
    x = proj(feats, sizes)
h, w = [int(v) for v in sizes[0]]
rows, cols = h // 28, w // 28
brk = torch.from_numpy(arr("v.token_embd.img_break"))
span = []
for rr in range(rows):
    span.extend(x[rr * cols:(rr + 1) * cols])
    if rr + 1 < rows:
        span.append(brk)
span = torch.stack(span)
json.dump({"ids": ids, "system": SYSTEM, "question": QUESTION, "rows": rows, "cols": cols,
           "tokens": [[float(f"{v:.7g}") for v in row] for row in span.tolist()]}, open(out, "w"))
print("ids", len(ids), "grid", rows, cols, "span", tuple(span.shape), "range", float(span.abs().max()))
