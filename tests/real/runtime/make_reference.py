#!/usr/bin/env python3
"""tests/real/runtime/make_reference.py -- regenerates the pinned greedy reference fixture (TEST TOOLING, dev only).

Purpose: the real-run test RR-W1-greedy compares nexus-runtime's greedy output on real checkpoints with the output of
the Hugging Face `transformers` reference implementation. This script produces that reference ONCE and stores it in
fixtures/greedy_reference.json together with the library versions and model revisions, so the test itself needs no
torch. Re-run only when the pinned models change, and review the diff.
Inputs: models fetched by scripts/real/fetch_models.py (path via $NEXUS_REAL_MODELS). Output: fixture JSON.
NOTE: generation_config.json of some models (Qwen) sets repetition_penalty; it is overridden to 1.0 here so the reference is plain greedy.
Security: reads only pinned, digest-verified local model folders; no network; no remote code (trust_remote_code is never
set, CWE-94). Dependencies (dev only, pinned in the fixture): torch, transformers.
Usage: NEXUS_REAL_MODELS=/tmp/nexus-real-models /path/to/venv/bin/python tests/real/runtime/make_reference.py
"""
import json
import os
import sys
from pathlib import Path

import torch
import transformers
from transformers import AutoModelForCausalLM, AutoTokenizer

ROOT = Path(__file__).resolve().parents[3]
LOCK = json.loads((ROOT / "scripts/real/models.lock.json").read_text())["models"]
MODELS = Path(os.environ.get("NEXUS_REAL_MODELS", Path.home() / ".cache/nexus-real-models"))
PROMPTS = ["The capital of France is", "def fibonacci(n):", "Once upon a time, there was a", "1 + 1 ="]
NEW_TOKENS = 24
CASES = ["smollm2-135m-instruct", "smollm2-135m-base", "qwen2.5-0.5b-instruct"]


def main() -> int:
    torch.manual_seed(0)
    out = {"transformers": transformers.__version__, "torch": torch.__version__, "new_tokens": NEW_TOKENS, "models": {}}
    for mid in CASES:
        folder = MODELS / mid
        if not folder.is_dir():
            print(f"skip {mid}: not fetched", file=sys.stderr)
            continue
        tok = AutoTokenizer.from_pretrained(folder)
        model = AutoModelForCausalLM.from_pretrained(folder, dtype=torch.float32).eval()
        cfg = model.config
        entry = {"revision": LOCK[mid]["revision"], "bos_token_id": cfg.bos_token_id, "eos_token_id": cfg.eos_token_id, "prompts": []}
        for p in PROMPTS:
            ids = tok(p, add_special_tokens=False).input_ids
            rec = {"prompt": p, "hf_prompt_ids": ids}
            for label, prefix in (("plain", []), ("with_bos", [cfg.bos_token_id] if cfg.bos_token_id is not None else None)):
                if prefix is None:
                    continue
                t = torch.tensor([prefix + ids])
                with torch.no_grad():
                    g = model.generate(input_ids=t, attention_mask=torch.ones_like(t), max_new_tokens=NEW_TOKENS, do_sample=False, repetition_penalty=1.0, top_k=None, top_p=None, temperature=None,
                                       pad_token_id=cfg.eos_token_id or 0)
                gen = g[0][t.shape[1]:].tolist()
                rec[label] = {"token_ids": gen, "text": tok.decode(gen)}
            entry["prompts"].append(rec)
        # chat-template reference for instruct models
        if "instruct" in mid:
            msgs = [{"role": "user", "content": "What is the capital of France? Answer in one word."}]
            text = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
            ids = tok(text, add_special_tokens=False).input_ids
            t = torch.tensor([ids])
            with torch.no_grad():
                g = model.generate(input_ids=t, attention_mask=torch.ones_like(t), max_new_tokens=NEW_TOKENS, do_sample=False, repetition_penalty=1.0, top_k=None, top_p=None, temperature=None, pad_token_id=cfg.eos_token_id or 0)
            gen = g[0][t.shape[1]:].tolist()
            entry["chat"] = {"messages": msgs, "rendered": text, "prompt_ids": ids, "token_ids": gen, "text": tok.decode(gen)}
        out["models"][mid] = entry
        print(f"done {mid}", file=sys.stderr)
    (Path(__file__).parent / "fixtures" / "greedy_reference.json").write_text(json.dumps(out, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
