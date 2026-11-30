#!/usr/bin/env python3 -I
"""tests/real/production/live_grow_quality.py -- measure what model growth did to quality. TEST TOOLING.

Purpose: `nexus-runtime grow` adds real parameters (depth stacking, FFN widening, MoE up-cycling), but the new capacity
is untrained, so quality must be MEASURED, never assumed (UNX-QA-10). This script loads each given GGUF with llama.cpp
(llama-cpp-python), computes perplexity on a fixed public-domain evaluation text, and runs one greedy prompt, so a
grown model can be compared with its parents. Function-preserving growth (duplicated neurons / experts) should match
its parent's perplexity closely; mixed growth usually scores worse until trained.

Inputs: `--model NAME=PATH` (repeatable), optional `--text FILE` (UTF-8; default: the built-in passages below),
        `--ctx` (default 512), `--threads`, `--prompt`, `--max-tokens`.
Outputs: one JSON line per model on stdout: name, file size, parameters (from llama.cpp), tokens scored, mean NLL,
        perplexity, seconds, the greedy answer (first 200 chars). Exit 1 if a model fails to load or score.
Trust boundary: model files are local, untrusted bytes parsed by llama.cpp; no network, nothing is written.
Security: no shell, no eval; paths are printed only as their basename; CWE-400: ctx and token caps.
Dependencies: llama-cpp-python 0.3.16 (pinned; pip install llama-cpp-python==0.3.16), numpy.
"""
import argparse
import json
import math
import os
import sys
import time

# Public-domain evaluation passages (Project Gutenberg texts, pre-1928, and a plain technical paragraph written for
# this test). Kept short so small cloud machines can score many models.
DEFAULT_TEXT = """It was the best of times, it was the worst of times, it was the age of wisdom, it was the age of
foolishness, it was the epoch of belief, it was the epoch of incredulity, it was the season of Light, it was the season
of Darkness, it was the spring of hope, it was the winter of despair, we had everything before us, we had nothing
before us, we were all going direct to Heaven, we were all going direct the other way.

It is a truth universally acknowledged, that a single man in possession of a good fortune, must be in want of a wife.
However little known the feelings or views of such a man may be on his first entering a neighbourhood, this truth is
so well fixed in the minds of the surrounding families, that he is considered the rightful property of some one or
other of their daughters.

Water boils at one hundred degrees Celsius at sea level. At higher altitudes the air pressure is lower, so water boils
at a lower temperature, which is why cooking pasta in the mountains takes longer. A pressure cooker works the other
way: it raises the pressure inside the pot so that water stays liquid above its normal boiling point.

def fibonacci(n):
    a, b = 0, 1
    for _ in range(n):
        a, b = b, a + b
    return a
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", action="append", required=True, help="NAME=PATH to a GGUF")
    ap.add_argument("--text", help="evaluation text file (UTF-8)")
    ap.add_argument("--ctx", type=int, default=512)
    ap.add_argument("--threads", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--prompt", default="Question: What is 17 times 23? Answer:")
    ap.add_argument("--max-tokens", type=int, default=24)
    a = ap.parse_args()
    if not 64 <= a.ctx <= 8192 or not 1 <= a.max_tokens <= 256:
        print(json.dumps({"error": "ctx must be 64..8192 and max-tokens 1..256"}))
        return 2
    import numpy as np
    from llama_cpp import Llama

    text = DEFAULT_TEXT
    if a.text:
        with open(a.text, encoding="utf-8") as f:
            text = f.read(1 << 20)
    failed = 0
    for item in a.model:
        name, _, path = item.partition("=")
        rec = {"name": name, "file": os.path.basename(path)}
        try:
            rec["bytes"] = os.path.getsize(path)
            t0 = time.time()
            llm = Llama(model_path=path, n_ctx=a.ctx, n_threads=a.threads, logits_all=True, verbose=False, seed=0)
            rec["load_seconds"] = round(time.time() - t0, 2)
            rec["parameters"] = int(llm._model.n_params()) if hasattr(llm, "_model") else None
            toks = llm.tokenize(text.encode("utf-8"), add_bos=True)
            nll, n = 0.0, 0
            t1 = time.time()
            # Non-overlapping windows of ctx tokens; every window predicts its own tokens 1..end.
            for start in range(0, len(toks) - 1, a.ctx):
                win = toks[start:start + a.ctx]
                if len(win) < 2:
                    break
                llm.reset()
                llm.eval(win)
                logits = np.asarray(llm.scores[: len(win)], dtype=np.float64)
                logits -= logits.max(axis=1, keepdims=True)
                logp = logits - np.log(np.exp(logits).sum(axis=1, keepdims=True))
                for i in range(len(win) - 1):
                    nll -= logp[i, win[i + 1]]
                    n += 1
            rec["tokens_scored"] = n
            rec["mean_nll"] = round(nll / n, 5)
            rec["perplexity"] = round(math.exp(nll / n), 4)
            rec["score_seconds"] = round(time.time() - t1, 2)
            llm.reset()
            out = llm(a.prompt, max_tokens=a.max_tokens, temperature=0.0, top_k=1)
            rec["greedy_answer"] = out["choices"][0]["text"][:200]
            del llm
        except Exception as e:  # report and continue with the next model
            rec["error"] = type(e).__name__ + ": " + str(e)[:200].replace(path, os.path.basename(path))
            failed += 1
        print(json.dumps(rec), flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
