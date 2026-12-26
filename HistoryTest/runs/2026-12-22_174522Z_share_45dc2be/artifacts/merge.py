# Throwaway: adds a PEFT LoRA adapter to a Hugging Face model's weights with plain numpy and writes the merged model.
# Usage: python3 -I merge.py BASE_DIR ADAPTER_DIR OUT_DIR. Independent of the engine's own code on purpose.
import json, math, os, shutil, struct, sys
import numpy as np
base, ad, out = sys.argv[1:4]
def header(p):
    with open(p, "rb") as f:
        n = struct.unpack("<Q", f.read(8))[0]
        assert n < 100 << 20
        return json.loads(f.read(n)), 8 + n
def load(p):
    h, off = header(p)
    m = np.memmap(p, dtype=np.uint8, mode="r")
    r = {}
    for k, v in h.items():
        if k == "__metadata__":
            continue
        a, b = v["data_offsets"]
        raw = m[off + a: off + b]
        if v["dtype"] == "BF16":
            x = np.frombuffer(raw.tobytes(), dtype="<u2").astype(np.uint32) << 16
            x = x.view(np.float32)
        else:
            x = np.frombuffer(raw.tobytes(), dtype={"F32": "<f4", "F16": "<f2"}[v["dtype"]]).astype(np.float32)
        r[k] = x.reshape(v["shape"])
    return r
cfg = json.load(open(os.path.join(ad, "adapter_config.json")))
scale = cfg["lora_alpha"] / (math.sqrt(cfg["r"]) if cfg.get("use_rslora") else cfg["r"])
w, l = load(os.path.join(base, "model.safetensors")), load(os.path.join(ad, "adapter_model.safetensors"))
n = 0
for k in sorted(l):
    if not k.endswith(".lora_A.weight"):
        continue
    stem = k[: -len(".lora_A.weight")]
    t = stem.removeprefix("base_model.model.") + ".weight"
    w[t] = w[t] + scale * (l[stem + ".lora_B.weight"] @ l[k])
    n += 1
os.makedirs(out, exist_ok=True)
hdr, at = {}, 0
for k, v in w.items():
    hdr[k] = {"dtype": "F32", "shape": list(v.shape), "data_offsets": [at, at + v.nbytes]}
    at += v.nbytes
b = json.dumps(hdr).encode()
b += b" " * (-len(b) % 8)
with open(os.path.join(out, "model.safetensors"), "wb") as f:
    f.write(struct.pack("<Q", len(b)) + b)
    for v in w.values():
        f.write(np.ascontiguousarray(v, dtype="<f4").tobytes())
for f in ("config.json", "tokenizer.json", "generation_config.json", "tokenizer_config.json"):
    if os.path.exists(os.path.join(base, f)):
        shutil.copy(os.path.join(base, f), out)
print("merged", n, "layers, scale", scale)
