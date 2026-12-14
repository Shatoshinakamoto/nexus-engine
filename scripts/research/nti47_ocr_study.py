#!/usr/bin/env python3
"""NTI-47 study: OCR for scanned PDFs on CPU - character error rate (CER) of candidate engines on a fixture set.

Purpose
    Plan row NTI-47: `nexus-docconv` reads a PDF's text layer (NTI-2); a scanned PDF has no text layer, so nothing
    comes out. This study measures which OCR engine NEXUS should run for such pages, on the CPU first (GPU engines
    only under the GPU safety rule, on the owner's PC). Gate: CER on a fixture set.

    Fixture set (self-made, reproducible, no third-party documents): Markdown pages from this repository's own docs
    are rendered to born-digital PDFs (pandoc -> DOCX -> LibreOffice PDF). The ground truth of each page is its
    text layer (`pdftotext`). Each page is rasterised twice:
        clean   300 dpi greyscale (a good flatbed scan)
        scan    200 dpi, rotated 0.8 degrees, blur 0.5, Gaussian noise, JPEG quality 50 (a cheap office scan)
    Every engine reads every image; the score is CER = Levenshtein(ocr, truth) / len(truth) on text normalised to
    single spaces (case and punctuation kept), and WER the same on words.

Inputs
    --engine NAME=ARGV (repeatable): a command line with {img} where the image path goes, printing text on stdout
      (e.g. "tesseract=tesseract {img} - -l eng", "ocrs=/path/ocrs {img}").
    --docs FILE... Markdown files to render;  --pages N first pages per document (default 2)
    --work DIR (empty);  --out FILE (JSON, mode "x")

Outputs
    JSON: per engine and variant mean/median CER and WER, seconds per page, per-page rows. Exit 0 unless the
    tools are missing (2).

Security
    Argument vectors only, never a shell (CWE-78); each OCR call has a 120 s timeout and output is capped
    (CWE-400); the corpus is this repository's own docs (nothing downloaded); LibreOffice uses a throw-away profile.

Dependencies
    Python 3.10+ standard library; pandoc, LibreOffice (soffice), poppler (pdftotext, pdftoppm), ImageMagick
    (convert). Engines are external programs named on the command line.
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import statistics
import subprocess
import sys
import time
from pathlib import Path


def run(argv: list[str], timeout: int = 300, cwd: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, timeout=timeout, cwd=cwd)


def norm(s: str) -> str:
    return " ".join(s.replace("­", "").split())


def lev(a: list | str, b: list | str) -> int:
    """Levenshtein distance, O(len(a) * len(b)) time, O(len(b)) memory."""
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
        prev = cur
    return prev[-1]


def build(docs: list[str], work: Path, pages: int) -> list[dict]:
    """Renders each doc to PDF and returns page records with truth text and two image variants."""
    corpus = work / "corpus"
    corpus.mkdir()
    profile = work / "lo-profile"
    out = []
    for n, d in enumerate(docs):
        stem = f"d{n:02d}"
        docx = corpus / f"{stem}.docx"
        r = run(["pandoc", d, "-o", str(docx)])
        if r.returncode != 0:
            continue
        run(["soffice", f"-env:UserInstallation=file://{profile}", "--headless", "--convert-to", "pdf", "--outdir",
             str(corpus), str(docx)], timeout=300)
        pdf = corpus / f"{stem}.pdf"
        if not pdf.exists():
            continue
        for p in range(1, pages + 1):
            t = run(["pdftotext", "-f", str(p), "-l", str(p), "-layout", str(pdf), "-"])
            truth = norm(t.stdout.decode("utf-8", "replace"))
            if len(truth) < 200:
                continue
            base = corpus / f"{stem}-p{p}"
            run(["pdftoppm", "-f", str(p), "-l", str(p), "-r", "300", "-gray", "-png", "-singlefile", str(pdf),
                 str(base) + "-clean"])
            run(["pdftoppm", "-f", str(p), "-l", str(p), "-r", "200", "-gray", "-png", "-singlefile", str(pdf),
                 str(base) + "-raw200"])
            run(["convert", str(base) + "-raw200.png", "-background", "white", "-rotate", "0.8", "-blur", "0x0.5",
                 "-attenuate", "0.6", "+noise", "Gaussian", "-quality", "50", str(base) + "-scan.jpg"])
            out.append({"doc": Path(d).name, "page": p, "truth": truth,
                        "clean": str(base) + "-clean.png", "scan": str(base) + "-scan.jpg"})
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--engine", action="append", required=True)
    ap.add_argument("--docs", nargs="+", required=True)
    ap.add_argument("--pages", type=int, default=2)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    for tool in ("pandoc", "soffice", "pdftotext", "pdftoppm", "convert"):
        if run(["which", tool]).returncode != 0:
            print(f"missing tool: {tool}", file=sys.stderr)
            return 2
    work = Path(a.work)
    if not work.is_dir() or any(work.iterdir()):
        print("--work must be an existing empty directory", file=sys.stderr)
        return 2
    pages = build(a.docs, work, a.pages)
    engines = []
    for e in a.engine:
        name, argv = e.split("=", 1)
        engines.append((name, shlex.split(argv)))
    rows = []
    for pg in pages:
        for variant in ("clean", "scan"):
            for name, argv in engines:
                cmd = [x.replace("{img}", pg[variant]) for x in argv]
                t0 = time.monotonic()
                r = run(cmd, timeout=120)
                secs = time.monotonic() - t0
                text = norm(r.stdout[: 4 << 20].decode("utf-8", "replace"))
                truth = pg["truth"]
                cer = lev(text, truth) / max(1, len(truth))
                tw = truth.split()
                wer = lev(text.split(), tw) / max(1, len(tw))
                rows.append({"doc": pg["doc"], "page": pg["page"], "variant": variant, "engine": name,
                             "rc": r.returncode, "chars_truth": len(truth), "chars_ocr": len(text),
                             "cer": round(cer, 4), "wer": round(wer, 4), "seconds": round(secs, 2)})
                print(f"{pg['doc']} p{pg['page']} {variant:5} {name:10} CER {cer:.3f} WER {wer:.3f} {secs:.1f}s",
                      flush=True)
    summary = {}
    for name, _ in engines:
        for variant in ("clean", "scan"):
            rs = [r for r in rows if r["engine"] == name and r["variant"] == variant]
            if not rs:
                continue
            summary[f"{name}/{variant}"] = {
                "pages": len(rs),
                "cer_mean": round(statistics.mean(r["cer"] for r in rs), 4),
                "cer_median": round(statistics.median(r["cer"] for r in rs), 4),
                "wer_mean": round(statistics.mean(r["wer"] for r in rs), 4),
                "seconds_per_page": round(statistics.mean(r["seconds"] for r in rs), 2),
                "failed_runs": sum(1 for r in rs if r["rc"] != 0),
            }
    with open(a.out, "x", encoding="utf-8") as f:
        json.dump({"study": "NTI-47 OCR CER", "pages": len(pages), "docs": a.docs, "summary": summary,
                   "rows": rows}, f, indent=2)
    for k, v in summary.items():
        print(k, v)
    return 0


if __name__ == "__main__":
    sys.exit(main())
