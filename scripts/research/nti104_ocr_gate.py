#!/usr/bin/env python3
"""NTI-104 gate: the scanned-PDF OCR fallback of `nexus-docconv` on scanned fixture PDFs.

Purpose
    Plan row NTI-104 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Gate:
      (a) scanned fixture pages convert with median CER under 3% (clean scans);
      (b) no page escapes the jail (checked by the Rust test tests/nti104_ocr.rs: a fake OCR tool tries to open a
          socket, delete, rename, mkdir and write a file - all must fail);
      (c) text-layer PDFs are unchanged byte for byte (OCR on vs NEXUS_DOCCONV_OCR=off) for every PDF that converted
          before; a PDF refused before (a page wrongly flagged as needing OCR) must now convert.
    Pages are the same self-made pages as the NTI-47 study (this repository's own docs rendered to born-digital PDF,
    truth = pdftotext). Each page image is wrapped into a scanned PDF (no text layer) four ways, the way real
    scanners and tools write them:
        zip   8-bit grey, FlateDecode            jpeg  DCTDecode (quality 60)
        bw    1-bit-looking grey, FlateDecode    g4    CCITT Group 4 (1-bit)
    for two image variants: clean (300 dpi) and scan (200 dpi, rotated, blurred, noisy, JPEG 50; NTI-47's "cheap
    office scan"). A mixed document (text page + scanned page) checks that page order and the text page survive.

Inputs
    --docconv BIN       the nexus-docconv binary (built with --features docconv)
    --docs FILE...      Markdown sources (pages rendered as in NTI-47); --pages N (default 2)
    --text-pdfs FILE... text-layer PDFs for check (c)
    --work DIR (new)    --out FILE.json (mode "x")

Security
    Argument vectors only, no shell (CWE-78); every subprocess has a timeout; the corpus is this repository's own
    docs; LibreOffice runs with a throw-away profile.

Dependencies
    Python 3.10+ standard library; pandoc, soffice, poppler (pdftotext, pdftoppm, pdfunite), ImageMagick (convert);
    scripts/research/nti47_ocr_study.py (build/norm/lev helpers, same folder).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import nti47_ocr_study as s47  # noqa: E402  (same-folder helper module of the NTI-47 study)

ENCODINGS = {
    "zip": ["-compress", "Zip"],
    "jpeg": ["-compress", "JPEG", "-quality", "60"],
    "bw": ["-monochrome", "-compress", "Zip"],
    "g4": ["-monochrome", "-compress", "Group4"],
}


def convert(docconv: str, pdf: Path, ocr: bool = True) -> tuple[int, str]:
    env = {"PATH": "/usr/bin:/bin"}
    if not ocr:
        env["NEXUS_DOCCONV_OCR"] = "off"
    p = subprocess.run([docconv, str(pdf), "--timeout", "600"], capture_output=True, timeout=900, env=env)
    return p.returncode, p.stdout.decode("utf-8", "replace") if p.returncode == 0 else p.stderr.decode()[-200:]


def ocr_text(md: str) -> str:
    """The text of OCR pages only (drops the page marker comments)."""
    return s47.norm(re.sub(r"<!--[^>]*-->", " ", md))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--docconv", required=True)
    ap.add_argument("--docs", nargs="+", required=True)
    ap.add_argument("--pages", type=int, default=2)
    ap.add_argument("--text-pdfs", nargs="*", default=[])
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    work = Path(a.work)
    work.mkdir(parents=True, exist_ok=False)
    pages = s47.build(a.docs, work, a.pages)
    rows = []
    for pg in pages:
        variants = {"clean": pg["clean"], "scan": pg["scan"]}
        for vname, img in variants.items():
            for enc, opts in ENCODINGS.items():
                pdf = work / f"{Path(img).stem}-{enc}.pdf"
                s47.run(["convert", img, *opts, str(pdf)])
                code, out = convert(a.docconv, pdf)
                if code != 0:
                    rows.append({"doc": pg["doc"], "page": pg["page"], "variant": vname, "encoding": enc,
                                 "ok": False, "error": out.strip()[:120]})
                    continue
                got = ocr_text(out)
                cer = s47.lev(got, pg["truth"]) / max(1, len(pg["truth"]))
                rows.append({"doc": pg["doc"], "page": pg["page"], "variant": vname, "encoding": enc, "ok": True,
                             "cer": round(cer, 4), "marked": "OCR (tesseract)" in out})
                print(json.dumps(rows[-1]), flush=True)
    # Mixed document: page 1 with its text layer + a scanned copy of page 2 of the same source.
    mixed = {}
    if pages:
        corpus = work / "corpus"
        src = corpus / "d00.pdf"
        p1 = corpus / "mixed-p1.pdf"
        s47.run(["pdfseparate", "-f", "1", "-l", "1", str(src), str(p1)])
        scan2 = next((work / f"{Path(p['clean']).stem}-zip.pdf" for p in pages if p["doc"] == pages[0]["doc"]
                      and p["page"] == 2), None)
        if p1.exists() and scan2 and scan2.exists():
            m = work / "mixed.pdf"
            s47.run(["pdfunite", str(p1), str(scan2), str(m)])
            code, out = convert(a.docconv, m)
            _, text_only = convert(a.docconv, p1)
            mixed = {"ok": code == 0, "text_page_first": code == 0 and out.find("<!-- page 2") > 0,
                     "text_page_kept": code == 0 and s47.norm(text_only)[:200] in s47.norm(out)}
    # (c) text-layer PDFs: byte-identical with OCR on and off.
    same = []
    # The born-digital corpus PDFs (text layer) are checked too, besides any named on the command line.
    for f in list(a.text_pdfs) + sorted(str(x) for x in (work / "corpus").glob("d*.pdf")):
        on = convert(a.docconv, Path(f), True)
        off = convert(a.docconv, Path(f), False)
        # A PDF that converted before (OCR off) must come out byte-identical; one that was refused before
        # (a page flagged as needing OCR) is listed as newly converted instead.
        same.append({"file": Path(f).name, "converted_before": off[0] == 0, "converted_now": on[0] == 0,
                     "identical": on == off})
    summary = {}
    for v in ("clean", "scan"):
        for enc in ENCODINGS:
            rs = [r for r in rows if r["variant"] == v and r["encoding"] == enc]
            ok = [r["cer"] for r in rs if r["ok"]]
            summary[f"{v}/{enc}"] = {"pages": len(rs), "converted": len(ok),
                                     "median_cer": round(statistics.median(ok), 4) if ok else None,
                                     "mean_cer": round(sum(ok) / len(ok), 4) if ok else None}
    clean_all = [r["cer"] for r in rows if r["variant"] == "clean" and r["ok"]]
    clean_n = sum(1 for r in rows if r["variant"] == "clean")
    gate_a = bool(clean_all) and len(clean_all) == clean_n and statistics.median(clean_all) < 0.03
    before = [x for x in same if x["converted_before"]]
    gate_c = bool(before) and all(x["identical"] for x in before) and all(x["converted_now"] for x in same)
    result = {"summary": summary, "clean_median_cer": round(statistics.median(clean_all), 4) if clean_all else None,
              "gate_a_clean_median_under_3pct_all_converted": gate_a, "mixed": mixed,
              "gate_c_text_pdfs_identical": gate_c, "text_pdfs": same, "rows": rows}
    with open(a.out, "x", encoding="utf-8") as f:
        json.dump(result, f, indent=1)
    print(json.dumps({k: v for k, v in result.items() if k != "rows"}, indent=1))
    return 0 if gate_a and gate_c and mixed.get("text_page_kept") and mixed.get("text_page_first") else 1


if __name__ == "__main__":
    sys.exit(main())
