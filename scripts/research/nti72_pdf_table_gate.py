#!/usr/bin/env python3
"""NTI-72 gate: does a PDF converter keep table shape and keep the text after a table OUT of the table?

Purpose
    `nexus-docconv` converts PDFs with pdf-inspector (via anydoc). On the NTI-45 fixture, pdf-inspector merged the
    numbered list that follows the budget table into the table's last row and added an empty column, although the
    PDF is tagged and its structure tree describes the table exactly. This script builds a deterministic corpus of
    self-written documents (a table of varying size followed by a list, paragraph or heading), renders each to PDF
    twice with LibreOffice (tagged and untagged), runs one or more converters on every PDF and scores:

        shape_ok     the converted Markdown has a table with exactly the source's rows x columns
        cells_ok     every source cell text appears in the matching converted cell (order kept)
        after_ok     no word of the text right after the table landed inside a table cell
        order_ok     a heading that follows the table still comes before its list (heading-list documents)
        recall       share of source words found in the output (multiset, case-folded)

    Pass (row gate): the fixed converter keeps shape and after-text on every tagged PDF and is never worse than the
    stock converter on any PDF (untagged PDFs must not change).

Inputs
    --converter NAME=PATH (repeatable): a converter program run as `PATH FILE.pdf` (argument vector, no shell),
    printing Markdown on stdout. --out DIR for the corpus and results. --count N documents (default 24).
Outputs
    DIR/corpus/*.md|*.docx|*-tagged.pdf|*-untagged.pdf, DIR/results.json, a summary table on stdout. Exit 0 always
    unless the environment is missing pandoc/soffice (2); the verdict is in the JSON (`verdict`).

Security controls
    - CWE-78: every program runs as an argument vector, never through a shell; converter paths must be absolute.
    - CWE-400: each conversion has a 60 s timeout; output read is capped at 8 MiB.
    - Self-written corpus only (no third-party documents, nothing downloaded); LibreOffice runs with a throw-away
      profile folder so no user profile or macro setting is touched.

Dependencies
    Python 3.10+ standard library, pandoc, soffice (LibreOffice). Standard library only: nothing to vet.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

# Fixed vocabulary: every document is made from these words so runs are reproducible and contain no real data.
WORDS = (
    "apple bridge copper delta ember falcon garden harbour island jasper kettle lantern meadow north orchard "
    "pepper quarry river saddle timber umber valley willow yarrow zephyr amber basil cedar dune elder fennel "
    "granite hazel indigo juniper kelp linen maple nettle olive pine quill rowan sage thyme"
).split()

AFTER_KINDS = ("numbered", "bullets", "paragraph", "heading-list")


def sentence(rng: random.Random, n: int) -> str:
    """Return a capitalised sentence of n vocabulary words (deterministic for a seeded rng)."""
    w = [rng.choice(WORDS) for _ in range(n)]
    return " ".join(w).capitalize() + "."


def make_doc(i: int) -> dict:
    """Build document i: intro, a table (2-8 data rows, 2-5 columns), then one kind of text after it.

    Returns a dict with the Markdown source, the table cells (header first) and the words of the after-text.
    """
    rng = random.Random(7200 + i)
    rows = 2 + i % 7
    cols = 2 + (i // 7) % 4
    header = [f"{rng.choice(WORDS).capitalize()}{c}" for c in range(cols)]
    body = []
    for r in range(rows):
        row = [f"{rng.choice(WORDS)} {r}" if c == 0 else str(rng.randint(10, 999)) for c in range(cols)]
        body.append(row)
    kind = AFTER_KINDS[i % len(AFTER_KINDS)]
    after_lines = []
    if kind == "numbered":
        after_lines = [f"{k + 1}. {sentence(rng, 6)}" for k in range(3)]
    elif kind == "bullets":
        after_lines = [f"- {sentence(rng, 5)}" for _ in range(3)]
    elif kind == "paragraph":
        after_lines = [sentence(rng, 14)]
    else:
        after_lines = ["## " + " ".join(rng.choice(WORDS) for _ in range(2)).capitalize(), ""]
        after_lines += [f"{k + 1}. {sentence(rng, 6)}" for k in range(3)]
    md = [f"# Report {i}", "", sentence(rng, 12), "", "## Table", ""]
    md.append("| " + " | ".join(header) + " |")
    md.append("|" + "|".join("---" for _ in range(cols)) + "|")
    for row in body:
        md.append("| " + " | ".join(row) + " |")
    md += [""] + after_lines + ["", sentence(rng, 8), ""]
    after_words = re.findall(r"[a-z]+", " ".join(after_lines).lower())
    # Heading words of the heading-list kind are excluded from after_ok: only body text is checked.
    if kind == "heading-list":
        after_words = re.findall(r"[a-z]+", " ".join(after_lines[2:]).lower())
    heading = after_lines[0][3:] if kind == "heading-list" else ""
    first_after = after_lines[2][3:] if kind == "heading-list" else ""
    return {"id": i, "md": "\n".join(md), "cells": [header] + body, "after_kind": kind, "after_words": after_words,
            "heading": heading, "first_after": first_after}


def run(argv: list[str], cwd: str | None = None, timeout: int = 120) -> subprocess.CompletedProcess:
    """Run a program as an argument vector (never a shell, CWE-78) and capture output."""
    return subprocess.run(argv, cwd=cwd, capture_output=True, timeout=timeout, check=False)


def build_corpus(out: Path, count: int) -> list[dict]:
    """Write the corpus: Markdown -> DOCX (pandoc) -> tagged and untagged PDF (LibreOffice, throw-away profile)."""
    corpus = out / "corpus"
    corpus.mkdir(parents=True, exist_ok=True)
    docs = [make_doc(i) for i in range(count)]
    for d in docs:
        stem = f"doc{d['id']:02d}"
        (corpus / f"{stem}.md").write_text(d["md"])
        r = run(["pandoc", f"{stem}.md", "-o", f"{stem}.docx"], cwd=str(corpus))
        if r.returncode != 0:
            raise SystemExit(f"pandoc failed on {stem}")
    prof = tempfile.mkdtemp(prefix="nti72-lo-")
    try:
        base = ["soffice", f"-env:UserInstallation=file://{prof}", "--headless", "--norestore"]
        docx = sorted(str(p.name) for p in corpus.glob("doc*.docx"))
        for tagged in (True, False):
            flt = 'pdf:writer_pdf_Export:{"UseTaggedPDF":{"type":"boolean","value":"%s"}}' % (
                "true" if tagged else "false"
            )
            tmp = corpus / ("t" if tagged else "u")
            tmp.mkdir(exist_ok=True)
            r = run(base + ["--convert-to", flt, "--outdir", str(tmp)] + [str(corpus / x) for x in docx], timeout=600)
            if r.returncode != 0:
                raise SystemExit("soffice failed")
            for p in tmp.glob("*.pdf"):
                p.rename(corpus / f"{p.stem}-{'tagged' if tagged else 'untagged'}.pdf")
            tmp.rmdir()
    finally:
        shutil.rmtree(prof, ignore_errors=True)
    for d in docs:
        stem = f"doc{d['id']:02d}"
        for t in ("tagged", "untagged"):
            pdf = corpus / f"{stem}-{t}.pdf"
            d[f"{t}_has_struct"] = pdf.exists() and b"StructTreeRoot" in pdf.read_bytes()
    return docs


def parse_tables(md: str) -> list[list[list[str]]]:
    """Return every Markdown pipe table as a list of rows of stripped cell strings (separator rows dropped)."""
    tables, cur = [], []
    for line in md.splitlines():
        s = line.strip()
        if s.startswith("|") and s.endswith("|") and len(s) > 1:
            cells = [c.strip() for c in s[1:-1].split("|")]
            if all(re.fullmatch(r":?-{3,}:?", c) for c in cells if c) and any(cells):
                continue
            cur.append(cells)
        else:
            if cur:
                tables.append(cur)
            cur = []
    if cur:
        tables.append(cur)
    return tables


def words(s: str) -> list[str]:
    """Lower-case word tokens (letters and digits) used for recall."""
    return re.findall(r"[a-z0-9]+", s.lower())


def score(doc: dict, md: str) -> dict:
    """Score one conversion against the document's ground truth (see module docstring for the fields)."""
    want = doc["cells"]
    tables = parse_tables(md)
    best = None
    for t in tables:
        if any(want[0][0].lower() in c.lower() for c in t[0]):
            best = t
            break
    shape_ok = best is not None and len(best) == len(want) and all(len(r) == len(want[0]) for r in best)
    cells_ok = shape_ok and all(
        w.lower() in g.lower() for wr, gr in zip(want, best) for w, g in zip(wr, gr)
    )
    in_tables = Counter(w for t in tables for r in t for c in r for w in words(c))
    after_hits = [w for w in doc["after_words"] if in_tables.get(w, 0) > 0 and w not in words(" ".join(sum(want, [])))]
    src, got = Counter(words(doc["md"])), Counter(words(md))
    recall = sum(min(n, got[w]) for w, n in src.items()) / max(1, sum(src.values()))
    # order_ok: for "heading-list" documents the heading after the table must still come before its list.
    order_ok = True
    if doc["heading"]:
        h, f = md.find(doc["heading"]), md.find(doc["first_after"])
        order_ok = 0 <= h < f
    return {
        "order_ok": order_ok,
        "tables": len(tables),
        "shape": None if best is None else f"{len(best)}x{max(len(r) for r in best)}",
        "want": f"{len(want)}x{len(want[0])}",
        "shape_ok": shape_ok,
        "cells_ok": cells_ok,
        "after_ok": not after_hits,
        "recall": round(recall, 4),
    }


def convert(path: str, pdf: Path) -> tuple[str, str | None]:
    """Run one converter on one PDF; returns (markdown, error code or None). 60 s timeout, 8 MiB cap (CWE-400)."""
    try:
        r = run([path, str(pdf)], timeout=60)
    except subprocess.TimeoutExpired:
        return "", "timeout"
    if r.returncode != 0:
        return "", f"exit-{r.returncode}"
    return r.stdout[: 8 << 20].decode("utf-8", "replace"), None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--converter", action="append", required=True, help="NAME=ABSOLUTE_PATH")
    ap.add_argument("--out", required=True)
    ap.add_argument("--count", type=int, default=24)
    a = ap.parse_args()
    if not (shutil.which("pandoc") and shutil.which("soffice")):
        print("pandoc and soffice are required", file=sys.stderr)
        return 2
    convs = []
    for c in a.converter:
        name, _, path = c.partition("=")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", name) or not os.path.isabs(path) or not os.access(path, os.X_OK):
            print(f"bad --converter {c!r}: need NAME=ABSOLUTE_EXECUTABLE_PATH", file=sys.stderr)
            return 2
        convs.append((name, path))
    out = Path(a.out)
    docs = build_corpus(out, max(1, min(a.count, 200)))
    rows = []
    for d in docs:
        for t in ("tagged", "untagged"):
            pdf = out / "corpus" / f"doc{d['id']:02d}-{t}.pdf"
            for name, path in convs:
                md, err = convert(path, pdf)
                s = score(d, md) if err is None else {"error": err, "shape_ok": False, "cells_ok": False,
                                                       "after_ok": False, "order_ok": False, "recall": 0.0}
                rows.append({"doc": d["id"], "pdf": t, "struct": d[f"{t}_has_struct"], "after_kind": d["after_kind"],
                             "converter": name, **s})
                (out / "corpus" / f"doc{d['id']:02d}-{t}.{name}.md").write_text(md)
    summary = {}
    for name, _ in convs:
        for t in ("tagged", "untagged"):
            sel = [r for r in rows if r["converter"] == name and r["pdf"] == t]
            summary[f"{name}/{t}"] = {
                "pdfs": len(sel),
                "shape_ok": sum(r["shape_ok"] for r in sel),
                "cells_ok": sum(r["cells_ok"] for r in sel),
                "order_ok": sum(r["order_ok"] for r in sel),
                "after_ok": sum(r["after_ok"] for r in sel),
                "min_recall": min(r["recall"] for r in sel),
                "mean_recall": round(sum(r["recall"] for r in sel) / len(sel), 4),
            }
    verdict = "n/a"
    if len(convs) >= 2:
        stock, fixed = convs[0][0], convs[-1][0]
        worse = []
        for d in docs:
            for t in ("tagged", "untagged"):
                s = next(r for r in rows if r["doc"] == d["id"] and r["pdf"] == t and r["converter"] == stock)
                f = next(r for r in rows if r["doc"] == d["id"] and r["pdf"] == t and r["converter"] == fixed)
                for k in ("shape_ok", "cells_ok", "after_ok", "order_ok"):
                    if s[k] and not f[k]:
                        worse.append(f"doc{d['id']:02d}-{t}:{k}")
                if f["recall"] + 1e-9 < s["recall"]:
                    worse.append(f"doc{d['id']:02d}-{t}:recall")
        tagged_fixed = summary[f"{fixed}/tagged"]
        all_tagged = tagged_fixed["pdfs"]
        ok = not worse and tagged_fixed["shape_ok"] == all_tagged and tagged_fixed["after_ok"] == all_tagged
        verdict = "pass" if ok else "fail"
        summary["worse_than_stock"] = worse
    result = {"verdict": verdict, "summary": summary, "rows": rows,
              "struct_tagged": sum(d["tagged_has_struct"] for d in docs),
              "struct_untagged": sum(d["untagged_has_struct"] for d in docs)}
    (out / "results.json").write_text(json.dumps(result, indent=1))
    print(json.dumps({"verdict": verdict, "summary": summary, "struct_tagged": result["struct_tagged"],
                      "struct_untagged": result["struct_untagged"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
