#!/usr/bin/env python3
"""NTI-65 study: notebook view - answers from picked sources with citations that resolve, on a local model.

Purpose
    Plan row NTI-65 (Open Notebook / NotebookLM idea): the person picks sources, asks questions, and gets answers
    whose citations open the exact source passage; optionally an audio overview read by the native TTS. Gate:
    citations resolve to the source (measured here) and the owner listens to one overview (a PC check).

    Notebook pipeline measured (all local):
        1. sources = the picked Markdown files, split into heading sections (<= 1,500 chars), ids file#N
        2. retrieval = BM25 over those sections only (top 4); nothing outside the picked sources is used
        3. a local model on a loopback NEXUS runtime answers in 1-3 sentences, each ending with [S1]..[S4]
    Two answer modes:
        cite      the model's answer as written
        verified  each sentence is kept only if every citation resolves to a shown passage AND the sentence's
                  content words overlap the cited passage (>= 50%, or the sentence's numbers/code spans all appear
                  in it); otherwise the sentence is dropped; an answer left empty becomes "Not in the sources."
    Metrics per mode: citation resolve rate (ids valid and mapped to file#section), answer correct (gold key in
    the answer), gold-source cited, supported sentences, and for out-of-scope questions the refusal rate.

Inputs
    run   --sources FILE... --questions FILE.json --endpoint URL --model NAME --out FILE.json
    attribute --run RUN.json --sources FILE... --questions FILE.json --out FILE.json
          (no model) the "attributed" mode on a finished run: the SYSTEM, not the model, attaches the citation.
          Each sentence of the model's answer (citations stripped) is kept only if one shown passage contains all
          its exact spans (numbers with units, `code`, quoted text) and >= 60% of its content words that are not
          already in the question; that passage
          becomes the sentence's citation. Added after the first run showed the 1.5B model almost never cites.
    Questions JSON: [{"q": str, "key": [str, ...] (any one counts) or [], "file": basename or null}]; an empty key
    list marks an out-of-scope question (the right answer is "Not in the sources").

Security
    Loopback endpoint only (sources never leave the machine, NIST SC-7). Model output is treated as text: citation
    ids are parsed with a fixed pattern and resolved only against the shown passages (no file access from model
    text, CWE-22); answers are capped (CWE-400); json.loads only (CWE-95). Output file mode "x".

Dependencies
    Python 3.10+ standard library.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import math
import re
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

STOP = set("a an the of to in on for and or is are be by with what which how does do it its at as from that this "
           "when where who whom into than then there these those can not no yes per one each".split())
CITE = re.compile(r"\[S(\d)\]")


def words(t: str) -> list[str]:
    return [w for w in re.findall(r"[a-z0-9][a-z0-9_.\-]*", t.lower()) if w not in STOP]


def claim_words(t: str) -> list[str]:
    """Tokens for attribution: like words(), but a trailing dot is not part of a token ("KiB." -> "kib").

    words() is kept unchanged so the recorded `run` stays reproducible (it is also the BM25 tokenizer).
    """
    return [w for w in re.findall(r"[a-z0-9](?:[a-z0-9_\-]|\.(?=[a-z0-9]))*", t.lower()) if w not in STOP]


def sections(path: Path) -> list[dict]:
    """Split a Markdown file into heading sections of at most 1,500 chars; id = basename#N."""
    out, buf, head = [], [], ""
    def flush():
        text = "\n".join(buf).strip()
        while text:
            out.append({"id": f"{path.name}#{len(out) + 1}", "heading": head, "text": text[:1500]})
            text = text[1500:]
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("#"):
            flush()
            buf, head = [line], line.lstrip("# ").strip()
        else:
            buf.append(line)
    flush()
    return out


class BM25:
    def __init__(self, docs: list[dict]):
        self.docs = docs
        self.tf = [Counter(words(d["heading"] + " " + d["text"])) for d in docs]
        self.len = [sum(t.values()) for t in self.tf]
        self.avg = sum(self.len) / max(1, len(self.len))
        df = Counter(w for t in self.tf for w in t)
        n = len(docs)
        self.idf = {w: math.log(1 + (n - c + 0.5) / (c + 0.5)) for w, c in df.items()}

    def top(self, q: str, k: int = 4) -> list[dict]:
        qs = words(q)
        sc = []
        for i, tf in enumerate(self.tf):
            s = sum(self.idf.get(w, 0) * tf[w] * 2.2 / (tf[w] + 1.2 * (0.25 + 0.75 * self.len[i] / self.avg))
                    for w in qs if w in tf)
            sc.append((s, i))
        return [self.docs[i] for s, i in sorted(sc, reverse=True)[:k] if s > 0]


def check_loopback(url: str) -> None:
    """SECURITY: refuse any non-loopback endpoint (NIST SC-7)."""
    host = urllib.parse.urlparse(url).hostname or ""
    if host != "localhost":
        try:
            if not ipaddress.ip_address(host).is_loopback:
                raise ValueError
        except ValueError:
            sys.exit(f"refused: endpoint must be loopback, got {host!r}")


def ask(endpoint: str, model: str, prompt: str, max_tokens: int = 200) -> tuple[str, float]:
    body = json.dumps({"model": model, "temperature": 0, "max_tokens": max_tokens,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(endpoint + "/v1/chat/completions", data=body,
                                 headers={"Content-Type": "application/json"})
    t0 = time.time()
    with urllib.request.urlopen(req, timeout=600) as r:  # loopback only (check_loopback)
        raw = r.read(1 << 20)
    return json.loads(raw)["choices"][0]["message"]["content"][:8000], time.time() - t0


def prompt_for(q: str, shown: list[dict]) -> str:
    ps = "\n\n".join(f"[S{i + 1}] ({p['id']}, {p['heading']})\n{p['text']}" for i, p in enumerate(shown))
    return ("Answer the question using ONLY the passages below. Write 1 to 3 short sentences. End every sentence "
            "with the passage label it comes from, like [S1]. If the passages do not contain the answer, reply "
            "exactly: Not in the sources.\n\nPASSAGES:\n" + ps + "\n\nQUESTION: " + q + "\nANSWER:")


def split_sentences(a: str) -> list[str]:
    parts = re.split(r"(?<=[.!?\]])\s+(?=[A-Z`\"(])", a.strip())
    return [p.strip() for p in parts if p.strip()]


def supported(sent: str, passage: str) -> bool:
    """Does the cited passage support the sentence? Numbers/code spans must all appear, or >=50% word overlap."""
    body = CITE.sub("", sent)
    pl = passage.lower()
    exact = re.findall(r"`([^`]+)`|(\d[\d,.]*\s?(?:KiB|MiB|GiB|%)?)", body)
    exact = [x or y for x, y in exact if (x or y).strip()]
    if exact and all(e.lower().strip() in pl for e in exact):
        return True
    ws = set(words(body))
    if not ws:
        return False
    return len(ws & set(words(passage))) / len(ws) >= 0.5


def verify(answer: str, shown: list[dict]) -> tuple[str, int, int]:
    """Keep only sentences whose citations resolve and support them; returns (answer, kept, dropped)."""
    kept, dropped = [], 0
    for s in split_sentences(answer):
        ids = [int(x) for x in CITE.findall(s)]
        ok = bool(ids) and all(1 <= i <= len(shown) for i in ids) and all(
            supported(s, shown[i - 1]["text"]) for i in ids)
        (kept.append(s) if ok else None)
        dropped += 0 if ok else 1
    return (" ".join(kept) if kept else "Not in the sources."), len(kept), dropped


def score(ans: str, shown: list[dict], qd: dict) -> dict:
    ids = [int(x) for x in CITE.findall(ans)]
    resolved = [i for i in ids if 1 <= i <= len(shown)]
    refused = "not in the sources" in ans.lower()
    key = qd["key"]
    correct = (refused and not key) or (bool(key) and any(k.lower() in ans.lower() for k in key))
    gold_cited = bool(qd.get("file")) and any(shown[i - 1]["id"].split("#")[0] == qd["file"] for i in resolved)
    sents = [s for s in split_sentences(ans) if CITE.search(s)]
    sup = sum(all(1 <= int(i) <= len(shown) and supported(s, shown[int(i) - 1]["text"]) for i in CITE.findall(s))
              for s in sents)
    return {"citations": len(ids), "resolved": len(resolved), "refused": refused, "correct": correct,
            "gold_cited": gold_cited, "cited_sentences": len(sents), "supported_sentences": sup,
            "resolved_to": [shown[i - 1]["id"] for i in resolved]}


def attribute_one(answer: str, shown: list[dict], question: str = "") -> tuple[str, int, int]:
    """System-side citation: keep a sentence only if a shown passage fully supports it; cite that passage.

    Words the sentence merely repeats from the question do not count toward the overlap (they restate the
    question, they are not the claim).
    """
    kept, dropped = [], 0
    for sent in split_sentences(CITE.sub("", answer)):
        if "not in the sources" in sent.lower():
            continue
        exact = [x or y or z for x, y, z in re.findall(r"`([^`]+)`|\"([^\"]+)\"|(\d[\d,.]*\s?(?:KiB|MiB|GiB|%)?)", sent)]
        exact = [e.strip().lower() for e in exact if e.strip()]
        ws = set(claim_words(sent)) - set(claim_words(question))
        best, best_ov = None, 0.0
        for i, p in enumerate(shown):
            pl = p["text"].lower()
            if not all(e in pl for e in exact):
                continue
            ov = len(ws & set(claim_words(p["text"]))) / len(ws) if ws else (1.0 if exact else 0.0)
            if ov > best_ov:
                best, best_ov = i, ov
        if best is not None and best_ov >= 0.6:
            kept.append(sent.rstrip() + f" [S{best + 1}]")
        else:
            dropped += 1
    return (" ".join(kept) if kept else "Not in the sources."), len(kept), dropped


def cmd_attribute(a) -> int:
    secs = [s for f in a.sources for s in sections(Path(f))]
    by_id = {s["id"]: s for s in secs}
    qs = {q["q"]: q for q in json.load(open(a.questions, encoding="utf-8"))}
    run = json.load(open(a.run, encoding="utf-8"))
    rows = []
    for r in run["rows"]:
        shown = [by_id[i] for i in r["shown"]]
        ans, kept, dropped = attribute_one(r["cite"]["answer"], shown, r["q"])
        rows.append({"q": r["q"], "answer": ans, "kept": kept, "dropped": dropped, **score(ans, shown, qs[r["q"]]),
                     "raw_correct": r["cite"]["correct"]})
    ins = [r for r in rows if qs[r["q"]]["key"]]
    oos = [r for r in rows if not qs[r["q"]]["key"]]
    summ = {"in_scope_correct": sum(r["correct"] for r in ins), "in_scope": len(ins),
            "out_of_scope_refused": sum(r["refused"] for r in oos), "out_of_scope": len(oos),
            "citations": sum(r["citations"] for r in rows), "citations_resolved": sum(r["resolved"] for r in rows),
            "gold_source_cited": sum(r["gold_cited"] for r in ins),
            "wrong_raw_answers_dropped": sum(1 for r in ins if not r["raw_correct"] and r["refused"]),
            "wrong_raw_answers": sum(1 for r in ins if not r["raw_correct"]),
            "right_raw_answers_kept": sum(1 for r in ins if r["raw_correct"] and r["correct"]),
            "right_raw_answers": sum(1 for r in ins if r["raw_correct"]),
            "answers_without_citation": sum(1 for r in rows if r["citations"] == 0 and not r["refused"])}
    with open(a.out, "x", encoding="utf-8") as f:
        json.dump({"summary": summ, "rows": rows}, f, ensure_ascii=False, indent=1)
    print(json.dumps(summ, indent=1))
    for r in rows:
        print(("ok " if r["correct"] else "BAD") + " | " + r["q"][:55] + " | " + r["answer"][:110])
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--sources", nargs="+", required=True)
    r.add_argument("--questions", required=True)
    r.add_argument("--endpoint", default="http://127.0.0.1:11560")
    r.add_argument("--model", required=True)
    r.add_argument("--out", required=True)
    t = sub.add_parser("attribute")
    t.add_argument("--run", required=True)
    t.add_argument("--sources", nargs="+", required=True)
    t.add_argument("--questions", required=True)
    t.add_argument("--out", required=True)
    a = ap.parse_args()
    if a.cmd == "attribute":
        return cmd_attribute(a)
    check_loopback(a.endpoint)
    secs = [s for f in a.sources for s in sections(Path(f))]
    bm = BM25(secs)
    qs = json.load(open(a.questions, encoding="utf-8"))
    # Sanity: every gold key must really be in its gold file (otherwise the question set is wrong).
    for qd in qs:
        if qd["key"]:
            txt = next(Path(f).read_text(encoding="utf-8") for f in a.sources if Path(f).name == qd["file"])
            assert any(k in txt for k in qd["key"]), qd
    rows = []
    for qd in qs:
        shown = bm.top(qd["q"])
        raw, took = ask(a.endpoint, a.model, prompt_for(qd["q"], shown))
        ver, kept, dropped = verify(raw, shown)
        rows.append({"q": qd["q"], "shown": [p["id"] for p in shown], "seconds": round(took, 1),
                     "retrieved_gold": any(p["id"].split("#")[0] == qd.get("file") for p in shown),
                     "cite": {"answer": raw, **score(raw, shown, qd)},
                     "verified": {"answer": ver, "kept": kept, "dropped": dropped, **score(ver, shown, qd)}})
        print(json.dumps({"q": qd["q"][:50], "cite_ok": rows[-1]["cite"]["correct"],
                          "ver_ok": rows[-1]["verified"]["correct"]}), flush=True)
    summ = {}
    inscope = [r for r, q in zip(rows, qs) if q["key"]]
    oos = [r for r, q in zip(rows, qs) if not q["key"]]
    for mode in ("cite", "verified"):
        c = sum(r[mode]["citations"] for r in rows)
        summ[mode] = {
            "questions": len(rows),
            "in_scope_correct": sum(r[mode]["correct"] for r in inscope), "in_scope": len(inscope),
            "out_of_scope_refused": sum(r[mode]["refused"] for r in oos), "out_of_scope": len(oos),
            "citations": c, "citations_resolved": sum(r[mode]["resolved"] for r in rows),
            "gold_source_cited": sum(r[mode]["gold_cited"] for r in inscope),
            "cited_sentences": sum(r[mode]["cited_sentences"] for r in rows),
            "supported_sentences": sum(r[mode]["supported_sentences"] for r in rows),
            "answers_without_citation": sum(1 for r in rows if r[mode]["citations"] == 0 and not r[mode]["refused"]),
        }
    summ["retrieval_gold_in_top4"] = sum(r["retrieved_gold"] for r in inscope)
    summ["mean_seconds"] = round(sum(r["seconds"] for r in rows) / len(rows), 1)
    with open(a.out, "x", encoding="utf-8") as f:
        json.dump({"model": a.model, "summary": summ, "rows": rows}, f, ensure_ascii=False, indent=1)
    print(json.dumps(summ, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
