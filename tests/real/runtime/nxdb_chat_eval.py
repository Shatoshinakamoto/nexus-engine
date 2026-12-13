#!/usr/bin/env python3
# =============================================================================
# File: tests/real/runtime/nxdb_chat_eval.py
# Purpose: NXDB-39 evaluation of the runtime's NXDB chat hook. One `nexus-runtime serve` with one GGUF model answers
#          the nexus-database fact-eval multiple-choice items ("What is X? Choose the best description.") through
#          POST /v1/chat/completions in three conditions per item: no context, `nexus_catdb` (catdb file) and
#          `nexus_nxdb` (NXDB store, composed by the `nxdb` binary). It scores the chosen option, whether the answer
#          cites a passage `[n]`, and whether a cited NXDB passage is the item's gold document. `--free-form` sends
#          only the question (no options, no answer format) and counts an answer right when it contains the gold
#          option's words: the check for whether a model cites the NXDB sources when nothing else is asked of it.
# Inputs:  --runtime / --nxdb binaries, --model GGUF, --store (NXDB store folder), --catdb (catdb file), the fact-eval
#          files (items-nocontext.jsonl, gold.jsonl from scripts/bench/prepare_fact_eval.py in nexus-database).
# Outputs: one JSON report on stdout: numbers and per-item booleans only (never prompts, contexts or answers, which
#          hold DBpedia text); raw answers optionally to --raw (scratch, never committed).
# Security: the runtime binds 127.0.0.1 only; the model, catdb file and store are hard-linked or registered in a
#           fresh private temp models folder (removed at the end); no shell is used (subprocess argv lists); the
#           `nxdb` path reaches the runtime through NEXUS_NXDB_BIN (absolute path, CWE-426); HTTP timeouts bound
#           every call (CWE-400).
# Dependencies: Python 3 standard library only.
# =============================================================================
"""NXDB-39: fact-eval through the runtime chat hook, no context vs catdb vs NXDB (see the header)."""

import argparse
import http.client
import json
import os
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

LETTERS = "ABCDEFGH"


def free_port() -> int:
    """A free loopback port."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def link_in(src: Path, dst: Path) -> None:
    """Hard link (the runtime refuses symlinks out of its folders, CWE-59); copy across file systems."""
    try:
        os.link(src, dst)
    except OSError:
        shutil.copyfile(src, dst)


def post(port: int, body: dict) -> tuple:
    """POST /v1/chat/completions; returns (status, parsed body or None)."""
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=900)
    try:
        c.request("POST", "/v1/chat/completions", json.dumps(body), {"Content-Type": "application/json"})
        r = c.getresponse()
        raw = r.read()
        try:
            return r.status, json.loads(raw)
        except ValueError:
            return r.status, None
    finally:
        c.close()


def prompt_of(item: dict, free_form: bool = False) -> str:
    """The user message: the item's question and lettered options, or (free form) the bare question.

    Free form drops the fact-eval suffix "Choose the best description." so the message is an ordinary question.
    """
    if free_form:
        return item["question"].replace(" Choose the best description.", "")
    opts = "\n".join(f"{LETTERS[i]}) {o}" for i, o in enumerate(item["options"]))
    return f"{item['question']}\n{opts}\nAnswer with the letter of the best option first."


def error_code(d) -> str:
    """A short, safe error label from a refused request: the runtime's error text cut to 80 characters of
    [A-Za-z0-9 _:.,/-] (the report must stay free of corpus text and of anything that could inject markup)."""
    e = d.get("error") if isinstance(d, dict) else None
    msg = e.get("message") if isinstance(e, dict) else e
    if not isinstance(msg, str):
        return "unknown"
    # SECURITY: allow-list the characters kept so a hostile message cannot carry markup or control codes (CWE-117).
    return re.sub(r"[^A-Za-z0-9 _:.,/-]", "?", msg)[:80]


def mentions(answer: str, option: str) -> bool:
    """Free-form score: every word of the gold option appears in the answer (case-insensitive, whole words)."""
    words = re.findall(r"\w+", option.lower())
    have = set(re.findall(r"\w+", answer.lower()))
    return bool(words) and all(w in have for w in words)


def chosen(answer: str, n: int):
    """The option letter the answer gives first, or None."""
    m = re.search(r"\b([A-%s])\b" % LETTERS[n - 1], answer)
    return LETTERS.index(m.group(1)) if m else None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runtime", required=True)
    ap.add_argument("--nxdb", required=True)
    ap.add_argument("--model", required=True, help="GGUF file")
    ap.add_argument("--store", required=True, help="NXDB store folder")
    ap.add_argument("--catdb", required=True, help="catdb file built from the same corpus")
    ap.add_argument("--items", required=True, help="items-nocontext.jsonl")
    ap.add_argument("--gold", required=True, help="gold.jsonl")
    ap.add_argument("--limit", type=int, default=200)
    ap.add_argument("--max-tokens", type=int, default=24)
    ap.add_argument("--budget", type=int, default=1024, help="NXDB context budget (estimated tokens)")
    ap.add_argument("--raw", help="scratch JSONL of raw answers (never commit: DBpedia-derived text)")
    ap.add_argument("--conds", default="none,catdb,nxdb",
                    help="comma list of conditions to run, from none, catdb, nxdb (default all three)")
    ap.add_argument("--free-form", action="store_true",
                    help="send the bare question; right = the gold option's words appear in the answer")
    a = ap.parse_args()
    if not (1 <= a.limit <= 10_000 and 1 <= a.max_tokens <= 512 and 64 <= a.budget <= 8192):
        sys.exit("--limit 1..10000, --max-tokens 1..512, --budget 64..8192")
    # SECURITY: allow-listed condition names only (CWE-20).
    wanted = [c for c in a.conds.split(",") if c]
    if not wanted or any(c not in ("none", "catdb", "nxdb") for c in wanted) or len(set(wanted)) != len(wanted):
        sys.exit("--conds: a comma list of none, catdb, nxdb")
    items = [json.loads(line) for line in open(a.items, encoding="utf-8")][: a.limit]
    gold = {g["id"]: g for g in (json.loads(line) for line in open(a.gold, encoding="utf-8"))}
    tmp = Path(tempfile.mkdtemp(prefix="nxdb39-eval-"))
    raw = open(a.raw, "w", encoding="utf-8") if a.raw else None
    proc = None
    try:
        os.chmod(tmp, 0o700)
        link_in(Path(a.model), tmp / ("m" + Path(a.model).suffix))
        (tmp / ".nexus-catdb").mkdir(mode=0o700)
        link_in(Path(a.catdb), tmp / ".nexus-catdb" / "bench.catdb")
        (tmp / ".nexus-catdb" / "catdb.json").write_text(json.dumps({"enabled": True}))
        (tmp / ".nexus-nxdb").mkdir(mode=0o700)
        store = str(Path(a.store).resolve())
        (tmp / ".nexus-nxdb" / "nxdb.json").write_text(
            json.dumps({"enabled": True, "budget_tokens": a.budget, "stores": [{"name": "bench", "path": store}]}))
        port = free_port()
        env = dict(os.environ, NEXUS_NXDB_BIN=str(Path(a.nxdb).resolve()))
        proc = subprocess.Popen([a.runtime, "serve", "--models-dir", str(tmp), "--port", str(port)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        for _ in range(600):
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                c.request("GET", "/health")
                c.getresponse().read()
                c.close()
                break
            except OSError:
                time.sleep(0.1)
        all_conds = {"none": {}, "catdb": {"nexus_catdb": "bench"}, "nxdb": {"nexus_nxdb": "bench"}}
        conds = {k: v for k, v in all_conds.items() if k in wanted}
        res = {k: [] for k in conds}
        for it in items:
            for cond, extra in conds.items():
                body = {"model": "m", "messages": [{"role": "user", "content": prompt_of(it, a.free_form)}],
                        "max_tokens": a.max_tokens, "temperature": 0, **extra}
                t0 = time.time()
                st, d = post(port, body)
                secs = time.time() - t0
                row = {"id": it["id"], "http": st, "seconds": round(secs, 2)}
                if st == 200 and d:
                    ans = d["choices"][0]["message"].get("content") or ""
                    if a.free_form:
                        # SECURITY: scoring only reads the answer text; nothing from it is executed (CWE-94).
                        row["ok"] = mentions(ans, it["options"][it["answer"]])
                        row["answered"] = bool(ans.strip())
                    else:
                        pick = chosen(ans, len(it["options"]))
                        row["ok"] = pick == it["answer"]
                        row["answered"] = pick is not None
                    row["prompt_tokens"] = d.get("usage", {}).get("prompt_tokens")
                    cites = [int(x) for x in re.findall(r"\[(\d{1,3})\]", ans)]
                    row["cites"] = bool(cites)
                    rep = d.get("nexus_nxdb")
                    if cond == "nxdb":
                        row["context"] = rep is not None
                        srcs = (rep or {}).get("sources", [])
                        want = f"#{gold[it['id']]['doc']}"
                        row["gold_in_context"] = any(s["source"].endswith(want) for s in srcs)
                        row["cites_valid"] = bool(cites) and all(1 <= n <= len(srcs) for n in cites)
                        row["cites_gold"] = any(1 <= n <= len(srcs) and srcs[n - 1]["source"].endswith(want)
                                                for n in cites)
                        row["compose_ms"] = (rep or {}).get("compose_ms")
                        row["left_out_by_gate"] = (rep or {}).get("left_out_by_gate", 0)
                    if raw:
                        raw.write(json.dumps({"id": it["id"], "cond": cond, "answer": ans}) + "\n")
                else:
                    row["ok"] = False
                    row["answered"] = False
                    row["error"] = error_code(d)
                res[cond].append(row)
        summary = {}
        for cond, rows in res.items():
            n = len(rows)
            s = {"items": n, "accuracy": round(sum(r["ok"] for r in rows) / n, 4),
                 "answered": sum(r["answered"] for r in rows), "http_errors": sum(r["http"] != 200 for r in rows),
                 "cites_any": sum(r.get("cites", False) for r in rows),
                 "seconds_p50": round(statistics.median(r["seconds"] for r in rows), 2),
                 "prompt_tokens_mean": round(statistics.mean(r.get("prompt_tokens") or 0 for r in rows), 1)}
            if cond == "nxdb":
                s["with_context"] = sum(r.get("context", False) for r in rows)
                s["gold_in_context"] = sum(r.get("gold_in_context", False) for r in rows)
                s["cites_valid"] = sum(r.get("cites_valid", False) for r in rows)
                s["cites_gold"] = sum(r.get("cites_gold", False) for r in rows)
                ms = [r["compose_ms"] for r in rows if r.get("compose_ms") is not None]
                s["compose_ms_p50"] = round(statistics.median(ms), 2) if ms else None
                s["turns_with_passages_left_out"] = sum(bool(r.get("left_out_by_gate")) for r in rows)
            summary[cond] = s
        print(json.dumps({"model": Path(a.model).name, "items": len(items), "budget_tokens": a.budget,
                          "max_tokens": a.max_tokens, "free_form": a.free_form, "summary": summary,
                          "per_item": {k: [{kk: vv for kk, vv in r.items() if kk != "seconds"} for r in v]
                                       for k, v in res.items()}}, indent=1))
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
        if raw:
            raw.close()
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
