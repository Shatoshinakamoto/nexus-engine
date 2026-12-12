#!/usr/bin/env python3
"""NTI-3 study: does LLMLingua-2 prompt compression of retrieved context help NEXUS's local models?

File: scripts/research/nti3_compression_study.py

Purpose
    Measures, on fixed seeded question sets, what compressing the *context* part of a prompt (retrieved passages,
    a long document) with LLMLingua-2 does to answer quality, prompt tokens and latency when a local model answers
    through the native `nexus-runtime serve` (OpenAI-compatible endpoint). The question itself is never compressed
    (plan rule for NTI-4: never compress the person's own prompt). A development study only: nothing here ships,
    and the upstream `llmlingua` package is used only in this throwaway environment (plan section 5.3).

Subcommands
    prepare   build the item sets from pinned Hugging Face parquet files (HotpotQA distractor, SQuAD v1.1 long
              articles); seeded, deterministic; writes items.jsonl (+ a SHA-256 manifest of the item ids).
    compress  compress each item's context with one LLMLingua-2 model at one rate; writes compressed.jsonl.
    gen       ask the endpoint for every (item, condition); greedy decoding (temperature 0), one sample (the
              LiveCodeBench pass@1 discipline); writes answers.jsonl with usage and wall time.
    score     SQuAD-normalised exact match and F1 per set and condition, paired bootstrap 95% intervals of the
              change against the uncompressed baseline, token reduction, latency, and the NTI-3 gate verdict.
    export    numbers-only rows per answer (ids, question hashes, scores, tokens, timings) for the evidence archive.

Inputs / trust boundaries
    * Parquet files and model files from Hugging Face are untrusted data: read with pyarrow as columns only (no
      pickle), text kept as data. Run this script with `python3 -I` from its own folder; data paths are arguments.
    * The endpoint is a local loopback `nexus-runtime`; API keys are never needed or read.

Security controls
    * CWE-502: no pickle / eval of downloaded data; parquet read through pyarrow column access only.
    * CWE-400: item counts, context sizes and answer lengths are capped; HTTP responses are size-capped.
    * CWE-918: the endpoint must be http://127.0.0.1 or http://localhost (the study never sends data elsewhere).
    * CWE-532 / CC BY-SA: outputs keep ids, hashes, counts and short model answers; the evidence archive should keep
      only the score files (no dataset text).
    * Telemetry: callers set HF_HUB_DISABLE_TELEMETRY=1 and HF_HUB_OFFLINE=1 for the compressor (NTI-59).

Dependencies (study venv only, never shipped): pyarrow (parquet), llmlingua 0.2.2 + torch CPU + transformers (only
for `compress`). `prepare`, `gen` and `score` use the standard library plus pyarrow.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import random
import re
import string
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

MAX_ITEMS = 1000  # per set (CWE-400)
MAX_CONTEXT_WORDS = 1200  # long-document window (~1.6k tokens; keeps CPU prefill bounded: ~40 tok/s native on 4 vCPU)
MAX_ANSWER_TOKENS = 32
MAX_RESPONSE_BYTES = 1 << 20

SYSTEM = (
    "Answer the question using only the context. Reply with the answer only: a few words, no full sentence, "
    "no explanation."
)


# ----------------------------------------------------------------------------------------------------------- prepare
def _rows(parquet: Path, columns: list[str]):
    """Yields rows of `columns` from a parquet file as Python objects (no pickle; CWE-502)."""
    import pyarrow.parquet as pq  # study dependency, imported lazily

    table = pq.read_table(parquet, columns=columns)
    data = {c: table.column(c).to_pylist() for c in columns}
    for i in range(table.num_rows):
        yield {c: data[c][i] for c in columns}


def prepare_hotpot(parquet: Path, n: int, seed: int) -> list[dict]:
    """HotpotQA distractor: 10 paragraphs (2 gold, 8 distractors) as the retrieved context (catdb-style)."""
    rows = list(_rows(parquet, ["id", "question", "answer", "context"]))
    rnd = random.Random(seed)
    rnd.shuffle(rows)
    items = []
    for r in rows[:n]:
        ctx = r["context"]
        paras = [
            f"{title}: {''.join(sents).strip()}"
            for title, sents in zip(ctx["title"], ctx["sentences"])
        ]
        items.append(
            {
                "set": "hotpot",
                "id": r["id"],
                "question": r["question"].strip(),
                "answers": [r["answer"].strip()],
                "context": paras,
            }
        )
    return items


def prepare_squad_long(parquet: Path, n: int, seed: int) -> list[dict]:
    """SQuAD v1.1 long documents: all paragraphs of the question's article, cut to a window that holds the answer."""
    rows = list(_rows(parquet, ["id", "title", "context", "question", "answers"]))
    by_title: dict[str, list[str]] = collections.OrderedDict()
    for r in rows:
        paras = by_title.setdefault(r["title"], [])
        if r["context"] not in paras:
            paras.append(r["context"])
    rnd = random.Random(seed)
    rnd.shuffle(rows)
    items, seen_ctx = [], set()
    for r in rows:
        if len(items) >= n:
            break
        if r["context"] in seen_ctx:  # one question per paragraph: more varied documents
            continue
        paras = by_title[r["title"]]
        k = paras.index(r["context"])
        # Grow a window around the answer paragraph until the word budget is reached.
        lo, hi = k, k + 1
        words = len(paras[k].split())
        while True:
            grew = False
            for cand in (hi, lo - 1):
                if 0 <= cand < len(paras) and not (lo <= cand < hi):
                    w = len(paras[cand].split())
                    if words + w <= MAX_CONTEXT_WORDS:
                        words += w
                        lo, hi = min(lo, cand), max(hi, cand + 1)
                        grew = True
            if not grew:
                break
        if words < 700:  # too short to be a "long document"
            continue
        seen_ctx.add(r["context"])
        items.append(
            {
                "set": "squad-long",
                "id": r["id"],
                "question": r["question"].strip(),
                "answers": sorted(set(a.strip() for a in r["answers"]["text"])),
                "context": [f"{r['title'].replace('_', ' ')}"] + paras[lo:hi],
            }
        )
    return items


def cmd_prepare(a) -> int:
    n = min(a.n, MAX_ITEMS)
    items = prepare_hotpot(Path(a.hotpot), n, a.seed) + prepare_squad_long(Path(a.squad), n, a.seed)
    out = Path(a.out)
    with out.open("x", encoding="utf-8") as f:  # never overwrite (CWE-73)
        for it in items:
            f.write(json.dumps(it, ensure_ascii=False) + "\n")
    ids = "\n".join(f"{it['set']}:{it['id']}" for it in items).encode()
    print(json.dumps({"items": len(items), "per_set": collections.Counter(i["set"] for i in items),
                      "ids_sha256": hashlib.sha256(ids).hexdigest(),
                      "items_sha256": hashlib.sha256(out.read_bytes()).hexdigest()}))
    return 0


# ---------------------------------------------------------------------------------------------------------- compress
def cmd_compress(a) -> int:
    from llmlingua import PromptCompressor  # study dependency (MIT), imported lazily

    comp = PromptCompressor(model_name=a.model_path, use_llmlingua2=True, device_map="cpu")
    out = Path(a.out)
    n = 0
    with out.open("x", encoding="utf-8") as f:
        for line in Path(a.items).read_text(encoding="utf-8").splitlines():
            it = json.loads(line)
            t0 = time.perf_counter()
            r = comp.compress_prompt(
                it["context"], rate=a.rate, force_tokens=["\n", "?", "."], drop_consecutive=True
            )
            secs = time.perf_counter() - t0
            f.write(json.dumps({
                "set": it["set"], "id": it["id"], "condition": a.condition,
                "context": r["compressed_prompt"], "origin_tokens": r["origin_tokens"],
                "compressed_tokens": r["compressed_tokens"], "compress_seconds": round(secs, 4),
            }, ensure_ascii=False) + "\n")
            n += 1
    print(json.dumps({"condition": a.condition, "compressed": n}))
    return 0


# --------------------------------------------------------------------------------------------------------------- gen
def _check_endpoint(url: str) -> str:
    """SECURITY: the study talks to a loopback runtime only (CWE-918)."""
    u = urllib.parse.urlparse(url)
    if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost"):
        raise SystemExit("endpoint must be http://127.0.0.1:PORT or http://localhost:PORT")
    return url.rstrip("/")


def _ask(endpoint: str, model: str, context: str, question: str, timeout: float) -> dict:
    body = {
        "model": model,
        "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": f"Context:\n{context}\n\nQuestion: {question}\nAnswer:"},
        ],
        "temperature": 0,
        "max_tokens": MAX_ANSWER_TOKENS,
        "seed": 0,
        "stream": False,
    }
    req = urllib.request.Request(endpoint + "/v1/chat/completions", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    # Loopback only: bypass any outbound proxy from the environment.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    t0 = time.perf_counter()
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(MAX_RESPONSE_BYTES + 1)
    secs = time.perf_counter() - t0
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("response too large")
    j = json.loads(raw)
    text = (j.get("choices") or [{}])[0].get("message", {}).get("content") or ""
    return {"answer": text.strip()[:400], "usage": j.get("usage", {}), "seconds": round(secs, 4)}


def cmd_gen(a) -> int:
    endpoint = _check_endpoint(a.endpoint)
    items = {(i["set"], i["id"]): i for i in map(json.loads, Path(a.items).read_text(encoding="utf-8").splitlines())}
    conditions: dict[str, dict] = {"full": {}}
    for cf in a.compressed or []:
        for row in map(json.loads, Path(cf).read_text(encoding="utf-8").splitlines()):
            conditions.setdefault(row["condition"], {})[(row["set"], row["id"])] = row
    done = set()
    out = Path(a.out)
    if out.exists():  # resumable: skip what is already answered
        for row in map(json.loads, out.read_text(encoding="utf-8").splitlines()):
            done.add((row["set"], row["id"], row["condition"]))
    order = list(items)
    with out.open("a", encoding="utf-8") as f:
        for cond in sorted(conditions):
            for key in order:
                if (key[0], key[1], cond) in done:
                    continue
                it = items[key]
                if cond == "full":
                    ctx, csec = "\n".join(it["context"]), 0.0
                else:
                    c = conditions[cond].get(key)
                    if c is None:
                        continue
                    ctx, csec = c["context"], c["compress_seconds"]
                try:
                    r = _ask(endpoint, a.model, ctx, it["question"], a.timeout)
                    err = None
                except Exception as e:  # recorded (no silent drop); `score` reports it both ways
                    # The status code tells a runtime refusal (400, e.g. the locked child-safety gate) from an outage.
                    code = getattr(e, "code", None)
                    r, err = {"answer": "", "usage": {}, "seconds": None}, type(e).__name__ + (f" {code}" if code else "")
                f.write(json.dumps({"set": key[0], "id": key[1], "condition": cond, "answer": r["answer"],
                                    "prompt_tokens": r["usage"].get("prompt_tokens"),
                                    "completion_tokens": r["usage"].get("completion_tokens"),
                                    "seconds": r["seconds"], "compress_seconds": csec, "error": err},
                                   ensure_ascii=False) + "\n")
                f.flush()
    return 0


# ------------------------------------------------------------------------------------------------------------- score
def normalize(s: str) -> str:
    """SQuAD v1.1 answer normalisation (lower case, no punctuation, no articles, single spaces)."""
    s = s.lower()
    s = "".join(ch for ch in s if ch not in set(string.punctuation))
    s = re.sub(r"\b(a|an|the)\b", " ", s)
    return " ".join(s.split())


def f1(pred: str, gold: str) -> float:
    p, g = normalize(pred).split(), normalize(gold).split()
    common = collections.Counter(p) & collections.Counter(g)
    same = sum(common.values())
    if same == 0:
        return 0.0
    prec, rec = same / len(p), same / len(g)
    return 2 * prec * rec / (prec + rec)


def item_scores(pred: str, golds: list[str]) -> tuple[float, float]:
    em = max(float(normalize(pred) == normalize(g)) for g in golds)
    return em, max(f1(pred, g) for g in golds)


def paired_ci(a: list[float], b: list[float], iters: int = 10000, seed: int = 0) -> tuple[float, float, float]:
    """Mean of (b - a) and its 95% paired bootstrap interval, in points (x100)."""
    rnd = random.Random(seed)
    d = [y - x for x, y in zip(a, b)]
    n = len(d)
    means = sorted(sum(d[rnd.randrange(n)] for _ in range(n)) / n for _ in range(iters))
    return 100 * sum(d) / n, 100 * means[int(0.025 * iters)], 100 * means[int(0.975 * iters) - 1]


def cmd_score(a) -> int:
    items = {(i["set"], i["id"]): i for i in map(json.loads, Path(a.items).read_text(encoding="utf-8").splitlines())}
    rows = [json.loads(x) for x in Path(a.answers).read_text(encoding="utf-8").splitlines()]
    by = collections.defaultdict(dict)
    for r in rows:
        by[(r["set"], r["condition"])][r["id"]] = r
    sets = sorted({k[0] for k in by})
    conds = sorted({k[1] for k in by}, key=lambda c: (c != "full", c))
    report = {"sets": {}, "gate": {}, "excluded": {}}
    for s in sets:
        base = by[(s, "full")]
        report["sets"][s] = {}
        # Paired comparison: an item that errored in ANY condition (for example refused by the runtime's content gate
        # on the full context but not on a compressed one) is left out of every condition, so a refusal can neither
        # help nor hurt one side. The errors-as-wrong numbers are reported next to it.
        bad = {i for (s2, _c), rs in by.items() if s2 == s for i, r in rs.items() if r["error"]}
        report["excluded"][s] = {"items_errored_in_any_condition": len(bad),
                                 "errors_by_kind": dict(collections.Counter(
                                     r["error"] for (s2, _c), rs in by.items() if s2 == s
                                     for r in rs.values() if r["error"]))}
        for c in conds:
            cur = by.get((s, c), {})
            both = sorted(set(base) & set(cur))
            wrong_f1_b = [item_scores(base[i]["answer"], items[(s, i)]["answers"])[1] for i in both]
            wrong_f1_c = [item_scores(cur[i]["answer"], items[(s, i)]["answers"])[1] for i in both]
            ids = [i for i in both if i not in bad]
            em_b, f1_b, em_c, f1_c = [], [], [], []
            for i in ids:
                golds = items[(s, i)]["answers"]
                e, f = item_scores(base[i]["answer"], golds)
                em_b.append(e); f1_b.append(f)
                e, f = item_scores(cur[i]["answer"], golds)
                em_c.append(e); f1_c.append(f)
            pt_b = [base[i]["prompt_tokens"] or 0 for i in ids]
            pt_c = [cur[i]["prompt_tokens"] or 0 for i in ids]
            sec = [cur[i]["seconds"] or 0 for i in ids]
            csec = [cur[i]["compress_seconds"] or 0 for i in ids]
            errs = sum(1 for i in ids if cur[i]["error"])
            d_f1 = paired_ci(f1_b, f1_c)
            d_em = paired_ci(em_b, em_c)
            n = max(len(ids), 1)
            entry = {
                "n": len(ids), "errors": errs,
                "em": round(100 * sum(em_c) / n, 2), "f1": round(100 * sum(f1_c) / n, 2),
                "delta_em_pts": [round(x, 2) for x in d_em], "delta_f1_pts": [round(x, 2) for x in d_f1],
                "prompt_tokens_mean": round(sum(pt_c) / n, 1),
                "prompt_token_reduction_pct": round(100 * (1 - sum(pt_c) / max(sum(pt_b), 1)), 1),
                "answer_seconds_mean": round(sum(sec) / n, 3),
                "compress_seconds_mean": round(sum(csec) / n, 3),
                "end_to_end_seconds_mean": round((sum(sec) + sum(csec)) / n, 3),
                "errors_as_wrong": {
                    "n": len(both),
                    "f1": round(100 * sum(wrong_f1_c) / max(len(both), 1), 2),
                    "delta_f1_pts": [round(x, 2) for x in paired_ci(wrong_f1_b, wrong_f1_c)] if both else None,
                },
            }
            report["sets"][s][c] = entry
            if c != "full":
                ok = entry["prompt_token_reduction_pct"] >= 30 and entry["delta_f1_pts"][0] >= -1
                report["gate"].setdefault(c, []).append({"set": s, "pass": ok})
    for c, lst in report["gate"].items():
        report["gate"][c] = {"per_set": lst, "pass": all(x["pass"] for x in lst)}
    print(json.dumps(report, indent=2))
    return 0


def cmd_export(a) -> int:
    """Writes numbers only, one JSON row per answer, for the evidence archive.

    Security / licence: the datasets are CC BY-SA, so the archive keeps item ids, the SHA-256 of each question,
    per-item scores, token counts and timings, never the question, context, gold answers or model answers
    (CWE-532 for the same reason: no free text in archived logs).
    """
    items = {(i["set"], i["id"]): i for i in map(json.loads, Path(a.items).read_text(encoding="utf-8").splitlines())}
    with open(a.out, "x", encoding="utf-8") as out:  # SECURITY: a new file only (CWE-59)
        for line in Path(a.answers).read_text(encoding="utf-8").splitlines():
            r = json.loads(line)
            it = items[(r["set"], r["id"])]
            em, score = (None, None) if r["error"] else item_scores(r["answer"], it["answers"])
            out.write(json.dumps({
                "set": r["set"], "id": r["id"], "condition": r["condition"],
                "question_sha256": hashlib.sha256(it["question"].encode("utf-8")).hexdigest(),
                "em": em, "f1": None if score is None else round(score, 4),
                "prompt_tokens": r["prompt_tokens"], "completion_tokens": r["completion_tokens"],
                "seconds": r["seconds"], "compress_seconds": r["compress_seconds"], "error": r["error"],
            }) + "\n")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--hotpot", required=True); p.add_argument("--squad", required=True)
    p.add_argument("--n", type=int, default=100); p.add_argument("--seed", type=int, default=0)
    p.add_argument("--out", required=True)
    p = sub.add_parser("compress")
    p.add_argument("--items", required=True); p.add_argument("--model-path", required=True)
    p.add_argument("--rate", type=float, required=True); p.add_argument("--condition", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("gen")
    p.add_argument("--items", required=True); p.add_argument("--compressed", action="append")
    p.add_argument("--endpoint", required=True); p.add_argument("--model", required=True)
    p.add_argument("--timeout", type=float, default=600); p.add_argument("--out", required=True)
    p = sub.add_parser("score")
    p.add_argument("--items", required=True); p.add_argument("--answers", required=True)
    p = sub.add_parser("export")
    p.add_argument("--items", required=True); p.add_argument("--answers", required=True)
    p.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "compress" and not (0.05 <= a.rate <= 1.0):
        ap.error("--rate must be in 0.05..1.0")
    return {"prepare": cmd_prepare, "compress": cmd_compress, "gen": cmd_gen, "score": cmd_score,
            "export": cmd_export}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
