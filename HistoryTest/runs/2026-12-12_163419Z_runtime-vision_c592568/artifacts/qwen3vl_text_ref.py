"""Float32 end-to-end reference for Qwen3-VL (PRC-18): Hugging Face Qwen3VLForConditionalGeneration (DeepStack into the
first text layers, interleaved M-RoPE) with ALL weights taken from the llama.cpp GGUF pair (text Q8_0 + mmproj Q8_0,
dequantised by gguf-py), run greedy on one picture and question. Writes the last-prompt-position top-10 logits and
the greedy answer ids/text as JSON.
Usage: python -I qwen3vl_text_ref.py <gguf-py dir> <text.gguf> <mmproj.gguf> <hf dir> <picture.png> <question>
<out.json>. Local files only."""
import json, sys
sys.path.insert(0, sys.argv[1])
import numpy as np, torch
from PIL import Image
from gguf import GGUFReader
from gguf.quants import dequantize
from transformers import AutoProcessor
from transformers.models.qwen3_vl.configuration_qwen3_vl import Qwen3VLConfig
from transformers.models.qwen3_vl.modeling_qwen3_vl import Qwen3VLForConditionalGeneration

text_path, mm_path, hf_dir, pic, question, out = sys.argv[2:8]
torch.set_grad_enabled(False)
cfg = Qwen3VLConfig.from_pretrained(hf_dir)
cfg._attn_implementation = "eager"; cfg.vision_config._attn_implementation = "eager"; cfg.text_config._attn_implementation = "eager"
with torch.device("meta"):
    model = Qwen3VLForConditionalGeneration(cfg)
def load(path):
    r = GGUFReader(path)
    for t in r.tensors:
        yield t.name, lambda t=t: torch.from_numpy(dequantize(t.data, t.tensor_type).astype(np.float32).reshape([int(x) for x in reversed(t.shape)]))
sd = {}
L = "model.language_model."
tmap = {"attn_norm": "input_layernorm", "ffn_norm": "post_attention_layernorm", "attn_q": "self_attn.q_proj",
        "attn_k": "self_attn.k_proj", "attn_v": "self_attn.v_proj", "attn_output": "self_attn.o_proj",
        "attn_q_norm": "self_attn.q_norm", "attn_k_norm": "self_attn.k_norm", "ffn_gate": "mlp.gate_proj",
        "ffn_up": "mlp.up_proj", "ffn_down": "mlp.down_proj"}
for name, get in load(text_path):
    if name == "token_embd.weight":
        w = get(); sd[L + "embed_tokens.weight"] = w; sd["lm_head.weight"] = w
    elif name == "output_norm.weight":
        sd[L + "norm.weight"] = get()
    elif name == "output.weight":
        sd["lm_head.weight"] = get()
    else:
        _, i, rest = name.split(".", 2); base, kind = rest.rsplit(".", 1)
        sd[f"{L}layers.{i}.{tmap[base]}.{kind}"] = get()
V = "model.visual."
mm = dict(load(mm_path))
sd[V + "patch_embed.proj.weight"] = torch.stack([mm["v.patch_embd.weight"](), mm["v.patch_embd.weight.1"]()], dim=2)
simple = {"v.patch_embd.bias": "patch_embed.proj.bias", "v.position_embd.weight": "pos_embed.weight",
          "v.post_ln.weight": "merger.norm.weight", "v.post_ln.bias": "merger.norm.bias",
          "mm.0.weight": "merger.linear_fc1.weight", "mm.0.bias": "merger.linear_fc1.bias",
          "mm.2.weight": "merger.linear_fc2.weight", "mm.2.bias": "merger.linear_fc2.bias"}
for a, b in simple.items():
    sd[V + b] = mm[a]()
bmap = {"ln1": "norm1", "ln2": "norm2", "attn_qkv": "attn.qkv", "attn_out": "attn.proj", "ffn_up": "mlp.linear_fc1", "ffn_down": "mlp.linear_fc2"}
for i in range(cfg.vision_config.depth):
    for a, b in bmap.items():
        for k in ("weight", "bias"):
            sd[f"{V}blocks.{i}.{b}.{k}"] = mm[f"v.blk.{i}.{a}.{k}"]()
for j, layer in enumerate(cfg.vision_config.deepstack_visual_indexes):
    for a, b in (("norm", "norm"), ("fc1", "linear_fc1"), ("fc2", "linear_fc2")):
        for k in ("weight", "bias"):
            sd[f"{V}deepstack_merger_list.{j}.{b}.{k}"] = mm[f"v.deepstack.{layer}.{a}.{k}"]()
missing, unexpected = model.load_state_dict(sd, strict=False, assign=True)
assert not unexpected, unexpected[:5]
missing = [m for m in missing if "rotary" not in m and "inv_freq" not in m]
assert not missing, missing[:5]
# Non-persistent rotary buffers stayed on meta: rebuild them on the CPU.
model.model.language_model.rotary_emb = type(model.model.language_model.rotary_emb)(cfg.text_config)
model.model.visual.rotary_emb = type(model.model.visual.rotary_emb)(cfg.vision_config)
model = model.float().eval()

proc = AutoProcessor.from_pretrained(hf_dir)
msgs = [{"role": "user", "content": [{"type": "image"}, {"type": "text", "text": question}]}]
text = proc.apply_chat_template(msgs, add_generation_prompt=True, tokenize=False)
inp = proc(text=[text], images=[Image.open(pic).convert("RGB")], return_tensors="pt")
logits = model(**inp).logits[0, -1]
top = torch.topk(logits, 10)
gen = model.generate(**inp, max_new_tokens=48, do_sample=False)
new = gen[0, inp["input_ids"].shape[1]:].tolist()
answer = proc.tokenizer.decode(new, skip_special_tokens=True)
json.dump({"top_ids": top.indices.tolist(), "top_logits": top.values.tolist(), "answer_ids": new, "answer": answer},
          open(out, "w"))
print("top", top.indices.tolist()[:5], [round(x, 3) for x in top.values.tolist()[:5]]); print("answer", repr(answer))
