"""Independent float64 NumPy reference for jina-reranker-v1-tiny-en (PRC-14 test tool).

Reads the Hugging Face `model.safetensors` (BF16) and `tokenizer.json` (data only; no model code is imported or run)
and implements `JinaBertForSequenceClassification` from its published modeling file read as a specification:
post-LN BERT with ALiBi (Hugging Face slope rule incl. the halving for 12 heads), GeGLU MLP (`gated_layers` first
half activated with erf GELU), pooler (dense + tanh) on token 0, then `classifier`.
Writes the same JSON shape as rerank_ref.py, plus `logits_no_pooler` (classifier applied to tanh-free token 0, the
graph a GGUF without the pooler tensors computes: tanh(classifier(h0))).
Usage: python -I jina_ref.py <hf_model_dir> <out.json>
"""
import json
import math
import struct
import sys

import numpy as np
from tokenizers import Tokenizer

sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from rerank_pairs import PAIRS  # noqa: E402


def load_st(path):
    with open(path, "rb") as f:
        n = struct.unpack("<Q", f.read(8))[0]
        hdr = json.loads(f.read(n))
        base = 8 + n
        out = {}
        for k, v in hdr.items():
            if k == "__metadata__":
                continue
            a, b = v["data_offsets"]
            f.seek(base + a)
            raw = np.frombuffer(f.read(b - a), dtype=np.uint16)
            assert v["dtype"] == "BF16", v["dtype"]
            out[k] = (raw.astype(np.uint32) << 16).view(np.float32).astype(np.float64).reshape(v["shape"])
        return out


def slopes(n):
    def p2(n):
        start = 2 ** (-(2 ** -(math.log2(n) - 3)))
        return [start * start ** i for i in range(n)]
    if math.log2(n).is_integer():
        return p2(n)
    c = 2 ** math.floor(math.log2(n))
    return p2(c) + [x / 2 for x in slopes(2 * c)[0::2][: n - c]]


def ln(x, w, b, eps):
    m = x.mean(-1, keepdims=True)
    v = ((x - m) ** 2).mean(-1, keepdims=True)
    return (x - m) / np.sqrt(v + eps) * w + b


def gelu(x):
    return 0.5 * x * (1.0 + np.vectorize(math.erf)(x / math.sqrt(2.0)))


def main(d, out):
    cfg = json.load(open(f"{d}/config.json"))
    W = load_st(f"{d}/model.safetensors")
    tok = Tokenizer.from_file(f"{d}/tokenizer.json")
    H, nh, L, eps, ff = cfg["hidden_size"], cfg["num_attention_heads"], cfg["num_hidden_layers"], cfg["layer_norm_eps"], cfg["intermediate_size"]
    hd = H // nh
    sl = slopes(nh)
    res = {"model": "jina-reranker-v1-tiny-en", "pairs": [], "ids": [], "types": [], "logits": [], "logits_no_pooler": []}
    g = lambda k: W["bert." + k]
    for q, doc in PAIRS:
        enc = tok.encode(q, doc)
        ids, types = enc.ids, enc.type_ids
        n = len(ids)
        x = g("embeddings.word_embeddings.weight")[ids] + g("embeddings.token_type_embeddings.weight")[types]
        x = ln(x, g("embeddings.LayerNorm.weight"), g("embeddings.LayerNorm.bias"), eps)
        rel = np.abs(np.arange(n)[None, :] - np.arange(n)[:, None])
        for i in range(L):
            p = f"encoder.layer.{i}."
            lin = lambda name, t: t @ g(p + name + ".weight").T + g(p + name + ".bias")
            Q, K, V = lin("attention.self.query", x), lin("attention.self.key", x), lin("attention.self.value", x)
            heads = []
            for h in range(nh):
                s = slice(h * hd, (h + 1) * hd)
                sc = Q[:, s] @ K[:, s].T / math.sqrt(hd) + (-sl[h]) * rel
                sc = np.exp(sc - sc.max(-1, keepdims=True))
                sc /= sc.sum(-1, keepdims=True)
                heads.append(sc @ V[:, s])
            a = np.concatenate(heads, 1) @ g(p + "attention.output.dense.weight").T + g(p + "attention.output.dense.bias")
            x = ln(a + x, g(p + "attention.output.LayerNorm.weight"), g(p + "attention.output.LayerNorm.bias"), eps)
            gl = x @ g(p + "mlp.gated_layers.weight").T
            y = gelu(gl[:, :ff]) * gl[:, ff:]
            y = y @ g(p + "mlp.wo.weight").T + g(p + "mlp.wo.bias")
            x = ln(y + x, g(p + "mlp.layernorm.weight"), g(p + "mlp.layernorm.bias"), eps)
        pooled = np.tanh(x[0] @ g("pooler.dense.weight").T + g("pooler.dense.bias"))
        logit = pooled @ W["classifier.weight"].T + W["classifier.bias"]
        nopool = np.tanh(x[0] @ W["classifier.weight"].T + W["classifier.bias"])
        res["pairs"].append([q, doc])
        res["ids"].append(ids)
        res["types"].append(types)
        res["logits"].append(logit.tolist())
        res["logits_no_pooler"].append(nopool.tolist())
        print(q[:30], "|", doc[:30], logit.tolist(), nopool.tolist(), n)
    with open(out, "w") as f:
        json.dump(res, f, indent=1)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
