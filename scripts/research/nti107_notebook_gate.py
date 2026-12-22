#!/usr/bin/env python3
"""NTI-107 gate: the notebook view (`nexus-catdb notebook`) on the NTI-65 question set with a 7B-class local model.

Purpose
    Plan row NTI-107 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Gate:
      (a) at least 90% right on the 20 in-scope NTI-65 questions (the gold fact appears in the answer, not refused);
      (b) every shown citation opens its passage: the cited id is one of the shown passages, `notebook passage ID`
          returns it, it belongs to a picked document, and it holds the sentence's exact spans (numbers, `code`);
      (c) every out-of-scope question (4) is refused.
    Also reported: gold facts inside a CITED sentence, citations that point into the gold file, unsupported
    sentences shown marked, and that only picked sources were ever shown (distractor pages are taught too).
    The spoken overview is tried once; in the cloud there is no voice model, so `voice_unavailable` is the expected
    answer (the listening check is NTI-PC-65 on the owner's PC).

Inputs
    --catdb BIN --docconv BIN   release binaries (nexus-catdb; nexus-docconv is only found, Markdown needs no converter)
    --model ID --endpoint URL   local model on a loopback runtime
    --work DIR (new)            --out FILE.json (mode "x")

Security
    Argument vectors only, no shell (CWE-78); timeouts on every call; loopback endpoint checked here and again by
    the CLI; the corpus is this repository's own feature pages, taught with `nexus-catdb teach` (the person's path).

Dependencies
    Python 3.10+ standard library; tests/fixtures/nti65/questions.json.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
PICKED = ["agent-memory.md", "agent-transcripts.md", "document-conversion.md", "nexus-pack.md"]
# Taught too but NOT picked: retrieval must never show them.
DISTRACTORS = ["site-learning.md", "agent-roster.md", "held-tool-calls.md", "browser-agent.md"]


def run(argv: list[str], timeout: int = 900, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, timeout=timeout, env=env)


def spans(sentence: str) -> list[str]:
    """Independent re-check of exact spans: `code` and numbers (with a KiB/MiB/GiB/% unit when present)."""
    out = [m.lower() for m in re.findall(r"`([^`]+)`", sentence)]
    out += [m.lower() for m in re.findall(r"(?<![\w.])(\d[\d,.]*\d|\d)(?:\s?(?:KiB|MiB|GiB|%))?", sentence)]
    return out


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--catdb", required=True)
    p.add_argument("--docconv", required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--endpoint", default="http://127.0.0.1:11436")
    p.add_argument("--set", choices=["65", "114", "146", "148"], default="65",
                   help="65 = NTI-65 questions (NTI-107 gate); 114 = NEW NTI-114 question set (24 questions)")
    p.add_argument("--resume", action="store_true", help="reuse an existing --work dir and its rows.jsonl")
    p.add_argument("--work", required=True)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    if urlsplit(a.endpoint).hostname not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("endpoint must be loopback")
    work = Path(a.work)
    work.mkdir(exist_ok=a.resume)
    db = work / "notebook.catdb"
    picked, distractors = PICKED, DISTRACTORS
    qfile = "tests/fixtures/nti65/questions.json"
    if a.set == "114":
        # NTI-114: a new question set over four other pages (written before any retrieval change).
        picked = ["agent-roster.md", "held-tool-calls.md", "develop-converge.md", "hybrid-signatures.md"]
        distractors = ["site-learning.md", "browser-agent.md", "agent-memory.md", "nexus-pack.md"]
        qfile = "tests/fixtures/nti114/questions.json"
    if a.set == "146":
        # NTI-146: a NEW set (24 in-scope + 4 out-of-scope), written before the window change was run on it.
        picked = ["lan-tofu-pinning.md", "evidence-gate.md", "guard-override-ttl.md", "mdns-dns-sd.md"]
        distractors = ["site-learning.md", "browser-agent.md", "agent-memory.md", "nexus-pack.md"]
        qfile = "tests/fixtures/nti146/questions.json"
    if a.set == "148":
        # NTI-148: a NEW set (24 in-scope + 4 out-of-scope) over four other pages, written before any run on it.
        picked = ["iq-quant-dequant.md", "quantization-drift-bounds.md", "mesh-egress.md", "swarm-grants.md"]
        distractors = ["site-learning.md", "browser-agent.md", "agent-memory.md", "nexus-pack.md"]
        qfile = "tests/fixtures/nti148/questions.json"
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "NEXUS_DOCCONV_BIN": str(Path(a.docconv).resolve())}
    for name in ([] if (a.resume and db.exists()) else picked + distractors):
        cat = "docs/features" if name in picked else "docs/other"
        # Markdown files are taught in heading sections (passages of at most 1,500 characters, as in NTI-65).
        r = run([a.catdb, "--db", str(db), "teach", "--category", cat, "--file", str(ROOT / "docs/features" / name),
                 "--chunk-chars", "1500"], 300, env)
        assert r.returncode == 0, r.stderr.decode(errors="replace")
    picked_names = list(picked)
    pick = [x for n in picked_names for x in ("--doc", n)]
    qs = json.load(open(ROOT / qfile, encoding="utf-8"))
    rows = []
    cache = work / "rows.jsonl"
    cached = {}
    if a.resume and cache.exists():
        cached = {r["q"]: r for r in (json.loads(l) for l in open(cache, encoding="utf-8"))}
    for q in qs:
        if q["q"] in cached:
            rows.append(cached[q["q"]])
            continue
        t0 = time.monotonic()
        r = run([a.catdb, "--db", str(db), "notebook", "ask", q["q"], *pick, "--model", a.model,
                 "--endpoint", a.endpoint], 900)
        took = round(time.monotonic() - t0, 1)
        if r.returncode != 0:
            rows.append({"q": q["q"], "error": r.stderr.decode(errors="replace")[:200], "seconds": took})
            continue
        ans = json.loads(r.stdout)
        text = " ".join(s["text"] for s in ans["sentences"])
        cited_text = " ".join(s["text"] for s in ans["sentences"] if s["cite"])
        key = q["key"]
        in_scope = bool(key)
        right = (not ans["refused"] and any(k.lower() in text.lower() for k in key)) if in_scope else ans["refused"]
        right_cited = in_scope and any(k.lower() in cited_text.lower() for k in key)
        shown_ids = {s["id"]: s for s in ans["shown"]}
        resolved, bad = 0, []
        gold_cited = False
        for s in ans["sentences"]:
            if not s["cite"]:
                continue
            pid = s["passage_id"]
            pr = run([a.catdb, "--db", str(db), "notebook", "passage", str(pid)], 60)
            ok = pr.returncode == 0 and pid in shown_ids
            if ok:
                ptext = json.loads(pr.stdout)["text"]
                src = json.loads(pr.stdout)["source"]
                ok = (src.split("#part-")[0] in picked_names
                      and all(x in ptext.lower() for x in spans(s["text"]))
                      and shown_ids[pid]["label"] == s["cite"])
                gold_cited |= in_scope and src.split("#part-")[0] == q["file"]
            resolved += ok
            if not ok:
                bad.append([s["text"], pid])
        rows.append({"q": q["q"], "in_scope": in_scope, "right": right, "right_in_cited_sentence": right_cited,
                     "refused": ans["refused"], "sentences": len(ans["sentences"]),
                     "cited": sum(1 for s in ans["sentences"] if s["cite"]),
                     "unsupported_marked": sum(1 for s in ans["sentences"] if not s["cite"]),
                     "citations_resolved": resolved, "bad_citations": bad, "gold_cited": gold_cited,
                     "shown_sources": [s["source"] for s in ans["shown"]],
                     "only_picked_shown": all(s["source"].split("#part-")[0] in picked_names for s in ans["shown"]),
                     "answer": ans["markdown"], "seconds": took})
        with open(cache, "a", encoding="utf-8") as cf:
            cf.write(json.dumps(rows[-1], ensure_ascii=False) + "\n")
    ok_rows = [r for r in rows if "error" not in r]
    ins = [r for r in ok_rows if r["in_scope"]]
    oos = [r for r in ok_rows if not r["in_scope"]]
    cites = sum(r["cited"] for r in ok_rows)
    resolved = sum(r["citations_resolved"] for r in ok_rows)
    # The spoken overview: expected `voice_unavailable` in the cloud (no voice model installed).
    ov = run([a.catdb, "--db", str(db), "notebook", "overview", *pick, "--model", a.model, "--endpoint", a.endpoint,
              "--speak", str(work / "overview.wav")], 900)
    overview = {"exit": ov.returncode, "stderr": ov.stderr.decode(errors="replace")[:200],
                "wav_written": (work / "overview.wav").exists()}
    summary = {
        "model": a.model, "questions": len(qs), "errors": len(rows) - len(ok_rows),
        "in_scope_right": sum(r["right"] for r in ins), "in_scope": sum(1 for q in qs if q["key"]),
        "in_scope_right_in_cited_sentence": sum(r["right_in_cited_sentence"] for r in ins),
        "out_of_scope_refused": sum(r["right"] for r in oos), "out_of_scope": sum(1 for q in qs if not q["key"]),
        "citations": cites, "citations_resolved": resolved,
        "gold_file_cited": sum(r["gold_cited"] for r in ins),
        "unsupported_sentences_marked": sum(r["unsupported_marked"] for r in ok_rows),
        "only_picked_sources_shown": all(r["only_picked_shown"] for r in ok_rows),
        "mean_seconds": round(sum(r["seconds"] for r in rows) / max(1, len(rows)), 1),
        "overview_speech": overview,
    }
    summary["gate"] = {
        "a_in_scope_ge_90": summary["in_scope_right"] * 10 >= summary["in_scope"] * 9 and not summary["errors"],
        "b_citations_resolve": cites > 0 and resolved == cites and summary["only_picked_sources_shown"],
        "c_out_of_scope_refused": summary["out_of_scope_refused"] == summary["out_of_scope"],
    }
    summary["verdict"] = "pass" if all(summary["gate"].values()) else "fail"
    with open(a.out, "x", encoding="utf-8") as f:
        json.dump({"summary": summary, "rows": rows}, f, ensure_ascii=False, indent=1)
    print(json.dumps(summary, indent=1))
    for r in rows:
        print(("ok " if r.get("right") else "BAD") + " | " + r["q"][:60] + " | " + r.get("answer", r.get("error", ""))
              .replace("\n", " ")[:160])
    return 0 if summary["verdict"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
