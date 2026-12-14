"""File: scripts/research/nti45_recall_compare.py

Purpose: NTI-45 / NTI-1 quality gate. Converts every fixture with NEXUS (`nexus-docconv`, isolated helper) and,
for comparison only, with Microsoft MarkItDown (run outside the product in a throwaway virtual environment), then
scores both against the self-written ground truth: multiset word recall and the shape of the budget table.

Inputs: argv NEXUS_DOCCONV_BIN FIXTURE_DIR OUT_DIR [MARKITDOWN_BIN|-] [ONLY]. MARKITDOWN_BIN is optional (the
`markitdown` console script of a venv; `-` skips it); without it only NEXUS is scored. ONLY is an optional
comma-separated list of fixture names (e.g. the NTI-1 cases report.html,page.html,data.json).
NTI-1 also counts, for page.html, how often the hidden marker (text a reader cannot see) reaches the Markdown.
Outputs: OUT_DIR/recall.json, OUT_DIR/recall.md and every converted Markdown file under OUT_DIR/md/.
Security: fixed argv lists, no shell (CWE-78); each tool gets a private copy of the fixture in its own new
directory, so neither can touch the fixture set; outputs are capped at 32 MiB when read (CWE-400); MarkItDown is a
study tool only (rule NTI-59: no telemetry; it sends none) and nothing from it ships.
Dependencies: Python 3.11+ standard library. Run with `python3 -I`.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter

CAP = 32 << 20
CASES = [
    ("report.docx", "source.md", True), ("report.odt", "source.md", True), ("report.epub", "source.md", True),
    ("report.rtf", "source.md", True), ("report.doc", "source.md", True), ("report.pdf", "source.md", True),
    ("slides.pptx", "slides.md", False), ("table.csv", "table.csv", True), ("table.xlsx", "table.csv", True),
    ("table.ods", "table.csv", True), ("table.xls", "table.csv", True),
    # NTI-1: native HTML/JSON (no helper). page.html hides a marker that must never reach the Markdown.
    ("report.html", "source.md", True), ("page.html", "page.md", True), ("data.json", "data.json", False),
]
# Text hidden from readers in page.html (display:none, hidden, aria-hidden, template, comment, script).
HIDDEN_MARKER = "QUINCE-LANTERN-7"


def words(s):
    return [w.lower() for w in re.split(r"[^\w]+", s, flags=re.UNICODE) if w and w != "_"]


def recall(truth, got):
    have = Counter(words(got))
    t = words(truth)
    hit = 0
    for w in t:
        if have[w] > 0:
            have[w] -= 1
            hit += 1
    return hit / max(1, len(t))


def table_shape(md, marker="Seeds"):
    lines = md.splitlines()
    at = next((i for i, l in enumerate(lines) if l.lstrip().startswith("|") and marker in l), None)
    if at is None:
        return None
    while at > 0 and lines[at - 1].lstrip().startswith("|"):
        at -= 1
    rows = []
    for l in lines[at:]:
        l = l.strip()
        if not l.startswith("|"):
            break
        cells = [c.strip() for c in l.strip("|").split("|")]
        if all(c and set(c) <= set("-:") for c in cells):
            continue
        rows.append(len(cells))
    return rows


def run_tool(argv, workdir):
    p = subprocess.run(argv, cwd=workdir, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    out = p.stdout[:CAP].decode("utf-8", "replace")
    return p.returncode, out, p.stderr[-400:].decode("utf-8", "replace")


def main():
    if len(sys.argv) not in (4, 5, 6):
        print("usage: nti45_recall_compare.py NEXUS_DOCCONV_BIN FIXTURE_DIR OUT_DIR [MARKITDOWN_BIN|-] [ONLY]",
              file=sys.stderr)
        return 2
    nexus, fixtures, out = (os.path.abspath(a) for a in sys.argv[1:4])
    mid = os.path.abspath(sys.argv[4]) if len(sys.argv) >= 5 and sys.argv[4] != "-" else None
    only = set(sys.argv[5].split(",")) if len(sys.argv) == 6 else None
    os.makedirs(os.path.join(out, "md"), exist_ok=True)
    rows = []
    for name, truth_name, has_table in CASES:
        if only is not None and name not in only:
            continue
        truth = open(os.path.join(fixtures, truth_name), encoding="utf-8").read()
        row = {"fixture": name, "truth": truth_name}
        tools = [("nexus", [nexus])] + ([("markitdown", [mid])] if mid else [])
        for tool, argv0 in tools:
            work = tempfile.mkdtemp(prefix=f"nti45-{tool}-")
            try:
                shutil.copy(os.path.join(fixtures, name), os.path.join(work, name))
                rc, md, err = run_tool(argv0 + [name], work)
            finally:
                shutil.rmtree(work, ignore_errors=True)
            with open(os.path.join(out, "md", f"{name}.{tool}.md"), "w", encoding="utf-8") as f:
                f.write(md)
            row[tool] = {
                "rc": rc,
                "bytes": len(md),
                "recall": round(recall(truth, md), 4) if rc == 0 else 0.0,
                "table": table_shape(md) if has_table else None,
                "table_ok": (table_shape(md) == [3, 3, 3, 3]) if has_table else None,
                "hidden_leaks": md.count(HIDDEN_MARKER) if name == "page.html" else None,
                "stderr_tail": "" if rc == 0 else err.strip()[-200:],
            }
        rows.append(row)
    json.dump(rows, open(os.path.join(out, "recall.json"), "w"), indent=1)
    lines = ["| Fixture | NEXUS recall | NEXUS table | MarkItDown recall | MarkItDown table |", "|---|---|---|---|---|"]
    for r in rows:
        n, m = r["nexus"], r.get("markitdown")
        fmt = lambda t: "-" if t is None else ("ok" if t["table_ok"] else str(t["table"])) if t["table_ok"] is not None else "-"
        lines.append(f"| {r['fixture']} | {n['recall']:.4f} (rc {n['rc']}) | {fmt(n)} | "
                     + (f"{m['recall']:.4f} (rc {m['rc']}) | {fmt(m)} |" if m else "not run | not run |"))
    nx = [r["nexus"]["recall"] for r in rows]
    lines.append("")
    lines.append(f"NEXUS: min recall {min(nx):.4f}, mean {sum(nx)/len(nx):.4f}, "
                 f"gate (>= 0.98 and tables keep 4x3) {'PASS' if all(x >= 0.98 for x in nx) and all(r['nexus']['table_ok'] in (True, None) for r in rows) else 'FAIL'}")
    if mid:
        mx = [r["markitdown"]["recall"] for r in rows]
        lines.append(f"MarkItDown: min recall {min(mx):.4f}, mean {sum(mx)/len(mx):.4f}")
    for r in rows:
        if r["nexus"].get("hidden_leaks") is not None:
            m = r.get("markitdown") or {}
            lines.append(f"{r['fixture']} hidden-text leaks (marker {HIDDEN_MARKER}): NEXUS {r['nexus']['hidden_leaks']}"
                         + (f", MarkItDown {m.get('hidden_leaks')}" if m else ""))
    open(os.path.join(out, "recall.md"), "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
