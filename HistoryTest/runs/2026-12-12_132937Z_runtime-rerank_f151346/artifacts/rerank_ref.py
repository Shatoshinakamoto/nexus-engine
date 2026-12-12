"""Float64 Hugging Face reference for cross-encoder rerankers (NRT-2 / PRC-14 test tool).

Runs a model with the classes built into `transformers` (no remote code is loaded), torch CPU, float64, on fixed
query/document pairs and writes the tokenizer's pair ids, token types and raw logits as JSON. Read-only over the model
folder; no network.
Usage: python -I rerank_ref.py <hf_model_dir> <out.json>
"""
import json
import sys

import os

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rerank_pairs import PAIRS  # noqa: E402


def main(model_dir, out):
    tok = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir, torch_dtype=torch.float64).double().eval()
    res = {"model": model_dir.rstrip("/").split("/")[-1], "pairs": [], "ids": [], "types": [], "logits": []}
    for q, d in PAIRS:
        enc = tok(q, d, return_tensors="pt", return_token_type_ids=True)
        kw = {k: v for k, v in enc.items() if k in ("input_ids", "attention_mask", "token_type_ids")}
        with torch.no_grad():
            logits = model(**kw).logits[0].tolist()
        n = enc["input_ids"].shape[1]
        res["pairs"].append([q, d])
        res["ids"].append(enc["input_ids"][0].tolist())
        res["types"].append(enc["token_type_ids"][0].tolist() if "token_type_ids" in enc else [0] * n)
        res["logits"].append(logits)
        print(q[:30], "|", d[:30], logits, n)
    with open(out, "w") as f:
        json.dump(res, f, indent=1)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
