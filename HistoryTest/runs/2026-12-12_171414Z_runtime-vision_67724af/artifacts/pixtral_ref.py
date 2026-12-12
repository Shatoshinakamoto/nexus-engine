"""Float64 reference for the Pixtral vision tower, projector and prompt (PRC-18): Hugging Face transformers'
PixtralProcessor (prompt ids, pixels) and PixtralVisionModel with the weights of a llama.cpp mmproj GGUF (Q8_0 blocks
dequantised by gguf-py; q / k turned from the GGUF's adjacent-pair rotary layout into Hugging Face's split-half one by
the permutation of transformers' convert_pixtral_weights_to_hf), then the Llava projector (Linear, exact GELU,
Linear) and the [IMG_BREAK] rows, on one PNG whose sides are whole patches (no resize).
Also writes the ids of a text-only chat with a system turn and two user turns.
Usage: python -I pixtral_ref.py <gguf-py dir> <mmproj.gguf> <hf dir> <picture.png> <out.json>. Local files only."""
import json, sys
sys.path.insert(0, sys.argv[1])
import numpy as np, torch
from PIL import Image
from gguf import GGUFReader
from gguf.quants import dequantize
from transformers import AutoProcessor
from transformers.models.pixtral.configuration_pixtral import PixtralVisionConfig
from transformers.models.pixtral.modeling_pixtral import PixtralVisionModel

mm_path, hf_dir, pic, out = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
proc = AutoProcessor.from_pretrained(hf_dir)
QUESTION = "Name each shape in this picture with its colour."
msgs = [{"role": "user", "content": [{"type": "image"}, {"type": "text", "content": QUESTION}]}]
text = proc.apply_chat_template(msgs, add_generation_prompt=True, tokenize=False)
img = Image.open(pic).convert("RGB")
inp = proc(text=[text], images=[img], return_tensors="pt")
ids = inp["input_ids"][0].tolist()
pix = inp["pixel_values"].double()
sizes = inp["image_sizes"]
chat = [{"role": "system", "content": "Answer briefly."}, {"role": "user", "content": "Hi there!"},
        {"role": "assistant", "content": "Hello."}, {"role": "user", "content": "What is 2 + 3?"}]
chat_ids = proc.tokenizer(proc.apply_chat_template(chat, tokenize=False), add_special_tokens=False)["input_ids"]

cfg = PixtralVisionConfig(hidden_size=1024, intermediate_size=4096, num_hidden_layers=24, num_attention_heads=16,
                          head_dim=64, image_size=1024, patch_size=16, rope_theta=10000.0, hidden_act="silu")
cfg._attn_implementation = "eager"
model = PixtralVisionModel(cfg).double().eval()
r = GGUFReader(mm_path)
T = {t.name: t for t in r.tensors}
def arr(name):
    t = T[name]
    a = dequantize(t.data, t.tensor_type).astype(np.float64)
    return a.reshape([int(x) for x in reversed(t.shape)])
def permute(w, heads):
    # convert_pixtral_weights_to_hf: interleaved (adjacent-pair) rotary rows -> split-half rows.
    d1, d2 = w.shape
    return w.reshape(heads, d1 // heads // 2, 2, d2).transpose(0, 2, 1, 3).reshape(d1, d2)
sd = {"patch_conv.weight": arr("v.patch_embd.weight"), "ln_pre.weight": arr("v.pre_ln.weight")}
for i in range(cfg.num_hidden_layers):
    b = f"v.blk.{i}."; o = f"transformer.layers.{i}."
    sd[o + "attention_norm.weight"] = arr(b + "ln1.weight"); sd[o + "ffn_norm.weight"] = arr(b + "ln2.weight")
    sd[o + "attention.q_proj.weight"] = permute(arr(b + "attn_q.weight"), 16)
    sd[o + "attention.k_proj.weight"] = permute(arr(b + "attn_k.weight"), 16)
    sd[o + "attention.v_proj.weight"] = arr(b + "attn_v.weight"); sd[o + "attention.o_proj.weight"] = arr(b + "attn_out.weight")
    sd[o + "feed_forward.gate_proj.weight"] = arr(b + "ffn_gate.weight")
    sd[o + "feed_forward.up_proj.weight"] = arr(b + "ffn_up.weight")
    sd[o + "feed_forward.down_proj.weight"] = arr(b + "ffn_down.weight")
missing, unexpected = model.load_state_dict({k: torch.from_numpy(np.ascontiguousarray(v)) for k, v in sd.items()}, strict=False)
assert not unexpected, unexpected
assert all("rotary" in m for m in missing), missing
t = lambda n: torch.from_numpy(arr(n))
with torch.no_grad():
    feats = model(pix, image_sizes=sizes).last_hidden_state[0]
    x = torch.nn.functional.linear(feats, t("mm.1.weight"), t("mm.1.bias"))
    x = torch.nn.functional.gelu(x)
    x = torch.nn.functional.linear(x, t("mm.2.weight"), t("mm.2.bias"))
h, w = [int(v) for v in sizes[0]]
rows, cols = h // 16, w // 16
brk = t("v.token_embd.img_break")
span = []
for rr in range(rows):
    span.extend(x[rr * cols:(rr + 1) * cols])
    if rr + 1 < rows:
        span.append(brk)
span = torch.stack(span)
json.dump({"ids": ids, "chat_ids": chat_ids, "rows": rows, "cols": cols, "question": QUESTION,
           "tokens": [[float(f"{v:.7g}") for v in row] for row in span.tolist()]}, open(out, "w"))
print("ids", len(ids), "chat_ids", len(chat_ids), "grid", rows, cols, "span", tuple(span.shape),
      "range", float(span.abs().max()))
print("prompt head", ids[:6], "tail", ids[-16:])
