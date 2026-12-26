#!/usr/bin/env python3
"""NTI-105 gate: `nexus-docconv --front-matter MODEL` on held-out documents through the real converter.

Purpose
    Plan row NTI-105 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Gate:
      (a) >= 90% field accuracy (title, authors, date, doc_type, organization, language) on >= 40 held-out documents
          that went through the real converter (docx / odt / pdf / html);
      (b) zero ungrounded values in the output (every title / organization / author is in the converted text,
          every date is a date written in the text);
      (c) documents never leave the machine: the CLI refuses a non-loopback endpoint before it reads the document.
    --set 7 = tests/fixtures/nti105/heldout7.py: the NTI-152 gate (48 docs written by a separate writer; also needs
              authors >= 90% and organisation >= 85%).
    --set 6 = tests/fixtures/nti105/heldout6.py: the NTI-151 gate (48 docs; spent 2026-12-22, development data now).
    --set 5 = tests/fixtures/nti105/heldout5.py: the NTI-149 gate (48 docs; spent 2026-12-22, development data now).
    --set 4 = tests/fixtures/nti105/heldout4.py: the NTI-145 gate (48 docs; spent 2026-12-22, development data now).
    --set 3 = tests/fixtures/nti105/heldout3.py: the NTI-113 gate (44 docs; spent 2026-12-20, development data now).
    Documents: --set 2 (the first final gate) = tests/fixtures/nti105/heldout2.py, 40 hand-written documents
    committed before any prompt change and never used to choose wording. --set 1 = tests/fixtures/nti105/docs.py
    (30 docs) plus the 12 NTI-60 held-out docs: the first gate set, inspected after its runs, now development data.

Inputs
    --docconv BIN   nexus-docconv built with --features docconv
    --model ID      model id served by the local runtime; --endpoint URL (loopback)
    --runtime-pid N optional: the runtime's process id; its CPU time and peak memory go into the report (Linux /proc)
    --work DIR      new directory for rendered documents and raw outputs; --out FILE.json (mode "x")

Security
    Argument vectors only, no shell (CWE-78); every subprocess has a timeout; LibreOffice uses a throw-away profile;
    the endpoint is checked to be loopback here too (defence in depth, the CLI checks it again). Outputs hold only
    the fixture metadata (fictional people and organisations written for this gate).

Dependencies
    Python 3.10+ standard library; pandoc and soffice (cloud image); scripts/research/nti60_front_matter_study.py
    (grounded() and same() scoring helpers, same folder) so NTI-60 and NTI-105 score the same way.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
FIELDS = ["title", "authors", "date", "doc_type", "organization", "language"]


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # our own repository file, not downloaded code
    return mod


STUDY = _load(ROOT / "scripts/research/nti60_front_matter_study.py", "nti60_study")


def run(argv: list[str], timeout: int = 600, **kw) -> subprocess.CompletedProcess:
    """Runs an argument vector (never a shell string) with a timeout."""
    return subprocess.run(argv, capture_output=True, timeout=timeout, **kw)


def render(name: str, fmt: str, md: str, work: Path, profile: Path) -> Path:
    """Renders Markdown to `fmt` with pandoc (docx/odt/html) or pandoc + LibreOffice (pdf)."""
    src = work / f"{name}.md"
    src.write_text(md, encoding="utf-8")
    if fmt in ("docx", "odt", "html"):
        out = work / f"{name}.{fmt}"
        extra = ["--standalone", "--metadata", f"pagetitle={name}"] if fmt == "html" else []
        r = run(["pandoc", str(src), "-f", "markdown", "-o", str(out), *extra], 120)
    elif fmt == "pdf":
        docx = work / f"{name}-pdfsrc.docx"
        r = run(["pandoc", str(src), "-f", "markdown", "-o", str(docx)], 120)
        if r.returncode == 0:
            r = run(["soffice", f"-env:UserInstallation=file://{profile}", "--headless", "--convert-to", "pdf",
                     "--outdir", str(work / "pdf"), str(docx)], 300)
        out = work / "pdf" / f"{name}-pdfsrc.pdf"
    else:
        raise ValueError(fmt)
    if r.returncode != 0 or not out.exists():
        raise RuntimeError(f"render {name} {fmt}: {r.stderr.decode(errors='replace')[:300]}")
    return out


QUOTES = str.maketrans({"\u2019": "'", "\u2018": "'", "\u201c": '"', "\u201d": '"'})


def fold(v):
    """Folds typographic quotes (pandoc's smart quotes turn ' into a right single quote) before comparing."""
    if isinstance(v, str):
        return v.translate(QUOTES)
    if isinstance(v, list):
        return [fold(x) for x in v]
    return v


MONTHS = {  # month names / prefixes in the fixture languages (en, de, fr, es, it, nl)
    1: ["jan", "gen", "ene", "janv", "januar", "janvier"], 2: ["feb", "fév", "fev", "febr"],
    3: ["mar", "mär", "mrt", "maart"], 4: ["apr", "avr", "abr"], 5: ["may", "mai", "mag", "mei"],
    6: ["jun", "juin", "giu"], 7: ["jul", "juil", "lug"], 8: ["aug", "aoû", "aou", "ago"],
    9: ["sep", "set"], 10: ["oct", "okt", "ott"], 11: ["nov"], 12: ["dec", "dez", "déc", "dic"],
}


def date_written(iso: str, text: str) -> bool:
    """Independent gate-side check that an ISO date is written in `text` (numeric in any common order, or day +
    month name + year). Deliberately separate from the Rust grounding so the gate does not grade itself."""
    import re
    y, m, d = (int(x) for x in iso.split("-"))
    low = text.lower()
    nums = [f"{y}-{m:02d}-{d:02d}"]
    for dd in {str(d), f"{d:02d}"}:
        for mm in {str(m), f"{m:02d}"}:
            for sep in "./-":
                nums += [f"{dd}{sep}{mm}{sep}{y}", f"{mm}{sep}{dd}{sep}{y}"]
    if any(re.search(r"(?<!\d)" + re.escape(n) + r"(?!\d)", low) for n in nums):
        return True
    for w in re.finditer(r"(?<!\d)(\d{1,2})\.?(?:er|st|nd|rd|th)?\s+(?:de\s+)?([^\W\d_]+)\.?\s+(?:de\s+)?(\d{4})", low):
        if int(w[1]) == d and int(w[3]) == y and any(w[2].startswith(p) for p in MONTHS[m]):
            return True
    for w in re.finditer(r"([^\W\d_]+)\.?\s+(\d{1,2}),?\s+(\d{4})", low):
        if int(w[2]) == d and int(w[3]) == y and any(w[1].startswith(p) for p in MONTHS[m]):
            return True
    return False


def is_grounded(field: str, value, body: str) -> bool:
    """Grounding as the gate judges it: dates via date_written, names/titles as normalised substrings."""
    if field == "date":
        return date_written(value, body)
    return STUDY.grounded(field, fold(value), body.translate(QUOTES))


def parse_header(text: str) -> tuple[dict, str]:
    """Reads the YAML block `render_yaml` writes. Values are JSON-compatible (double-quoted, \\\\ and \\" escapes,
    `null`, `[...]`), so json.loads reads each one without a YAML library."""
    if not text.startswith("---\n"):
        raise ValueError("no front matter")
    end = text.index("\n---\n", 4)
    out: dict = {}
    for line in text[4:end].splitlines():
        key, _, val = line.partition(": ")
        if key == "dropped":
            out[key] = [x.strip() for x in val.strip("[]").split(",") if x.strip()]
        else:
            out[key] = json.loads(val)
    out["doc_type"] = out.pop("type", None)
    return out, text[end + 5:]


def proc_usage(pid: int | None) -> dict | None:
    """CPU seconds, resident and peak resident memory (MiB) of the local runtime, from /proc; None when not asked.

    `pid` is an int from argparse, so the path cannot be steered (CWE-22); only numbers are read."""
    if pid is None:
        return None
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    status = dict(l.split(":", 1) for l in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in l)
    mib = lambda k: round(int(status[k].split()[0]) / 1024)
    return {"cpu_seconds": round((int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"), 1),
            "rss_mib": mib("VmRSS"), "peak_rss_mib": mib("VmHWM")}


def cmd_all(a) -> int:
    split = urlsplit(a.endpoint)
    if split.hostname not in ("127.0.0.1", "localhost", "::1"):
        sys.exit("endpoint must be loopback")
    work = Path(a.work)
    # --resume finishes a run that was stopped: a document that already has an answer keeps it and is not asked again.
    work.mkdir(exist_ok=a.resume)
    profile = Path(tempfile.mkdtemp(prefix="lo-profile-"))
    if a.set == "8":
        # NTI-153 gate set: written blind by a separate writer, committed (316f6fc4) before any NTI-153 rule.
        items = list(_load(ROOT / "tests/fixtures/nti105/heldout8.py", "nti105_set8").DOCS)
        truth_files = []
    elif a.set == "7":
        # NTI-152 gate set: written without access to the rules or earlier sets, committed before any NTI-152 change.
        items = list(_load(ROOT / "tests/fixtures/nti105/heldout7.py", "nti105_set7").DOCS)
        truth_files = []
    elif a.set == "6":
        # NTI-151 gate set: committed before any NTI-151 change, never used to choose wording or rules.
        items = list(_load(ROOT / "tests/fixtures/nti105/heldout6.py", "nti105_set6").DOCS)
        truth_files = []
    elif a.set == "5":
        # NTI-149 gate set: committed before any NTI-149 change, never used to choose wording or rules.
        items = list(_load(ROOT / "tests/fixtures/nti105/heldout5.py", "nti105_set5").DOCS)
        truth_files = []
    elif a.set == "4":
        # NTI-145 gate set: committed before any NTI-145 change, never used to choose wording or rules.
        items = list(_load(ROOT / "tests/fixtures/nti105/heldout4.py", "nti105_set4").DOCS)
        truth_files = []
    elif a.set == "3":
        # NTI-113 gate set (authors follow-up): written before any NTI-113 change, never used to choose wording.
        items = list(_load(ROOT / "tests/fixtures/nti105/heldout3.py", "nti105_set3").DOCS)
        truth_files = []
    elif a.set == "2":
        # Final gate set (written after set 1 was inspected; never used to choose prompt wording).
        items = list(_load(ROOT / "tests/fixtures/nti105/heldout2.py", "nti105_set2").DOCS)
        truth_files = []
    else:
        items = list(_load(ROOT / "tests/fixtures/nti105/docs.py", "nti105_docs").DOCS)
        truth_files = [ROOT / "tests/fixtures/nti60/heldout/truth.jsonl"]
    hd = ROOT / "tests/fixtures/nti60/heldout"
    for t in (json.loads(l) for tf in truth_files for l in open(tf, encoding="utf-8")):
        # NTI-60 held-out docs are Markdown; send them through the DOCX converter like an office document.
        items.append((t["file"].removesuffix(".md"), "docx", (hd / t["file"]).read_text(encoding="utf-8"),
                      {f: t[f] for f in FIELDS}))
    rows = []
    usage_before = proc_usage(a.runtime_pid)
    per = {f: 0 for f in FIELDS}
    ungrounded: list = []
    misses: list = []
    for name, fmt, md, truth in items:
        saved = work / f"{name}.out.md"
        kept = a.resume and saved.is_file()
        if kept:
            # The converter prints nothing on failure, so an empty answer is a failure and counts as misses. The time
            # is the one between writing the document and writing the answer.
            out = saved.read_text(encoding="utf-8")
            source = work / "pdf" / f"{name}-pdfsrc.pdf" if fmt == "pdf" else work / f"{name}.{fmt}"
            took = round(saved.stat().st_mtime - source.stat().st_mtime, 2) if source.is_file() else 0.0
            r = subprocess.CompletedProcess([], 0 if out else 2, b"", b"no answer in the stopped run")
        else:
            doc = render(name, fmt, md, work, profile)
            t0 = time.monotonic()
            r = run([a.docconv, str(doc), "--front-matter", a.model, "--fm-endpoint", a.endpoint], 900)
            took = round(time.monotonic() - t0, 2)
            out = r.stdout.decode("utf-8", errors="replace")
            saved.write_text(out, encoding="utf-8")
        row = {"doc": name, "format": fmt, "exit": r.returncode, "seconds": took, "kept": kept}
        if r.returncode != 0:
            row["error"] = r.stderr.decode(errors="replace")[:200]
            rows.append(row)
            for f in FIELDS:
                misses.append([name, f, None, truth[f]])
            continue
        pred, body = parse_header(out)
        row.update({f: pred.get(f) for f in FIELDS})
        row["dropped"] = pred.get("dropped", [])
        rows.append(row)
        for f in FIELDS:
            ok = STUDY.same(f, fold(pred.get(f)), fold(truth[f]))
            per[f] += ok
            if not ok:
                misses.append([name, f, pred.get(f), truth[f]])
            v = pred.get(f)
            # SECURITY/quality: grounding is judged against the converted body the person receives.
            if f in ("title", "date", "organization", "authors") and v not in (None, [], ""):
                if not is_grounded(f, v, body):
                    ungrounded.append([name, f, v])
    usage_after = proc_usage(a.runtime_pid)
    n = len(items)
    acc = sum(per.values()) / (n * len(FIELDS))
    # (c) a non-loopback endpoint is refused before any document is read (file path does not even exist).
    refusals = []
    for ep in ("http://example.com:80", "http://10.0.0.1:11436", "http://user@127.0.0.1:1", "https://[::2]:1"):
        r = run([a.docconv, str(work / "does-not-exist.pdf"), "--front-matter", a.model, "--fm-endpoint", ep], 60)
        refusals.append({"endpoint": ep, "exit": r.returncode, "stderr": r.stderr.decode(errors="replace")[:160]})
    refused_ok = all(x["exit"] != 0 and "does-not-exist" not in x["stderr"] for x in refusals)
    report = {
        "model": a.model, "set": a.set, "docs": n, "formats": {f: sum(1 for i in items if i[1] == f) for f in ("docx", "odt",
                                                                                                  "pdf", "html")},
        "field_accuracy": {f: round(per[f] / n, 3) for f in FIELDS}, "overall": round(acc, 4),
        "ungrounded_values": len(ungrounded), "ungrounded": ungrounded,
        "dropped_total": sum(len(r.get("dropped", [])) for r in rows),
        "errors": [r for r in rows if r.get("exit")], "mean_seconds": round(sum(r["seconds"] for r in rows) / n, 2),
        "loopback_refusals": refusals,
        "gate": {"a_accuracy_ge_90": acc >= 0.9 and n >= 40, "b_zero_ungrounded": not ungrounded,
                 # NTI-151 raised the authors target to 90 percent; NTI-152 added organisation at 85 percent.
                 ("d_authors_ge_90" if a.set in ("6", "7", "8") else "d_authors_ge_85"):
                     per["authors"] / n >= (0.90 if a.set in ("6", "7", "8") else 0.85),
                 **({"e_organization_ge_85": per["organization"] / n >= 0.85} if a.set in ("7", "8") else {}),
                 "c_loopback_only": refused_ok},
        "authors_accuracy": round(per["authors"] / n, 3), "misses": misses, "rows": rows,
    }
    secs = sorted(r["seconds"] for r in rows)
    report["seconds"] = {"p50": secs[n // 2], "p95": secs[min(n - 1, int(n * 0.95))], "max": secs[-1]}
    if usage_before and usage_after:
        report["runtime_usage"] = {
            "cpu_seconds_per_doc": round((usage_after["cpu_seconds"] - usage_before["cpu_seconds"]) / n, 1),
            "peak_rss_mib": usage_after["peak_rss_mib"], "rss_mib_after": usage_after["rss_mib"]}
    report["verdict"] = "pass" if all(report["gate"].values()) else "fail"
    with open(a.out, "x", encoding="utf-8") as fh:
        json.dump(report, fh, ensure_ascii=False, indent=1)
    print(json.dumps({k: report[k] for k in ("model", "docs", "field_accuracy", "overall", "ungrounded_values",
                                               "authors_accuracy", "dropped_total", "mean_seconds", "seconds", "runtime_usage", "gate", "verdict")
                      if k in report}, indent=1))
    return 0 if report["verdict"] == "pass" else 1


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--docconv", required=True)
    p.add_argument("--model", required=True)
    p.add_argument("--endpoint", default="http://127.0.0.1:11436")
    p.add_argument("--set", choices=["1", "2", "3", "4", "5", "6", "7", "8"], default="8",
                   help="7 = NTI-152 held-out set; 6 = NTI-151 held-out set (spent); 5 = NTI-149 held-out set (spent); 4 = NTI-145 held-out set (spent); 3 = NTI-113 held-out set (spent); 2 = NTI-105 held-out set (spent); 1 = development set")
    p.add_argument("--runtime-pid", type=int, help="record this runtime process's CPU time and peak memory")
    p.add_argument("--work", required=True)
    p.add_argument("--resume", action="store_true",
        help="finish a stopped run in the same --work folder; saved answers are kept, never asked again")
    p.add_argument("--out", required=True)
    return cmd_all(p.parse_args())


if __name__ == "__main__":
    sys.exit(main())
