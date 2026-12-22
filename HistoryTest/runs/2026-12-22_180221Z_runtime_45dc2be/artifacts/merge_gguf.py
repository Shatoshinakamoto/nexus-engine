# Throwaway: adds a llama.cpp GGUF LoRA adapter to a Hugging Face Llama model's weights (numpy, independent of the engine).
# Usage: python3 -I merge_gguf.py BASE_DIR ADAPTER.gguf OUT_DIR HEADS KV_HEADS
import json, os, shutil, struct, sys
import numpy as np
base, ad, out, heads, kv = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
b = open(ad, "rb").read(); p = 4 + 4
nt, nk = struct.unpack_from("<QQ", b, p); p += 16
def s():
    global p
    n = struct.unpack_from("<Q", b, p)[0]; p += 8; r = b[p:p + n].decode("utf-8", "replace"); p += n; return r
SZ = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f", 7: "?", 10: "Q", 11: "q", 12: "d"}
def val(t):
    global p
    if t == 8: return s()
    if t == 9:
        et, n = struct.unpack_from("<IQ", b, p); p += 12
        return [val(et) for _ in range(n)]
    f = "<" + SZ[t]; r = struct.unpack_from(f, b, p)[0]; p += struct.calcsize(f); return r
meta = {}
for _ in range(nk):
    k = s(); t = struct.unpack_from("<I", b, p)[0]; p += 4; meta[k] = val(t)
ts = []
for _ in range(nt):
    n = s(); nd = struct.unpack_from("<I", b, p)[0]; p += 4
    d = struct.unpack_from("<%dQ" % nd, b, p); p += 8 * nd
    ty, off = struct.unpack_from("<IQ", b, p); p += 12; ts.append((n, d, ty, off))
al = meta.get("general.alignment", 32); start = (p + al - 1) // al * al
print({k: v for k, v in meta.items() if not isinstance(v, list)})
T = {}
for n, d, ty, off in ts:
    dt = {0: "<f4", 1: "<f2"}[ty]; c = int(np.prod(d))
    T[n] = np.frombuffer(b, dtype=dt, count=c, offset=start + off).astype(np.float32).reshape(tuple(reversed(d)))
h = open(os.path.join(base, "model.safetensors"), "rb"); n = struct.unpack("<Q", h.read(8))[0]; hd = json.loads(h.read(n)); raw = h.read()
w = {}
for k, v in hd.items():
    if k == "__metadata__": continue
    x, y = v["data_offsets"]
    assert v["dtype"] == "BF16"
    w[k] = (np.frombuffer(raw, dtype="<u2", count=(y - x) // 2, offset=x).astype(np.uint32) << 16).view(np.float32).reshape(v["shape"])
NAMES = {"attn_q": "self_attn.q_proj", "attn_k": "self_attn.k_proj", "attn_v": "self_attn.v_proj", "attn_output": "self_attn.o_proj", "ffn_gate": "mlp.gate_proj", "ffn_up": "mlp.up_proj", "ffn_down": "mlp.down_proj"}
def unpermute(m, h):  # inverse of llama.cpp's reshape(h, 2, d/2, c).swapaxes(1, 2)
    d = m.shape[0] // h
    return m.reshape(h, d // 2, 2, m.shape[1]).swapaxes(1, 2).reshape(m.shape)
cnt = 0
for n in sorted(T):
    if not n.endswith(".weight.lora_a"): continue
    stem = n[:-len(".weight.lora_a")]; _, i, short = stem.split(".")
    A, B = T[n], T[stem + ".weight.lora_b"]
    if short in ("attn_q", "attn_k"): B = unpermute(B, heads if short == "attn_q" else kv)
    a = meta.get("adapter.lora.alpha", 0.0); sc = a / A.shape[0] if a else 1.0
    t = f"model.layers.{i}.{NAMES[short]}.weight"; w[t] = w[t] + sc * (B @ A); cnt += 1
os.makedirs(out, exist_ok=True); hdr, at = {}, 0
for k, v in w.items():
    hdr[k] = {"dtype": "F32", "shape": list(v.shape), "data_offsets": [at, at + v.nbytes]}; at += v.nbytes
j = json.dumps(hdr).encode(); j += b" " * (-len(j) % 8)
with open(os.path.join(out, "model.safetensors"), "wb") as f:
    f.write(struct.pack("<Q", len(j)) + j)
    for v in w.values(): f.write(np.ascontiguousarray(v, dtype="<f4").tobytes())
for f in ("config.json", "tokenizer.json"): shutil.copy(os.path.join(base, f), out)
print("merged", cnt, "scale", sc)
