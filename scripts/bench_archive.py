#!/usr/bin/env python3
"""bench_archive.py - the benchmark archive in HistoryTest/benchmarks/.

Purpose
    Every benchmark (token speed, time to first token, prefill, disk read throughput of sliced model loads,
    RAM and energy use) gets one folder with a full plain-English report (REPORT.md), its numbers in a
    machine-readable file (metrics.json) and its raw data compressed in a ZIP file (raw.zip). The folder sits
    next to the test-run archive (HistoryTest/runs/) and links the run that produced it, so the numbers can be
    reviewed later with full context to decide efficiency work (energy, token speed, output speed, disk wear).

Where it fits
    A development record, like HistoryTest/runs/. Nothing shipped reads it (the root .dockerignore excludes
    HistoryTest/ and the desktop apps bundle only their own build output). The test-run recorder
    scripts/history_test.py stays the source of truth for a run; this tool adds a benchmark view on top.

Commands (full reference: docs/commands/bench-archive.md)
    candidates                list recorded runs that look like benchmarks (for building sources.csv)
    add --from-run ID ...     make a benchmark entry from one recorded run (plus optional metrics/raw files)
    backfill [--sources CSV]  make entries for every run listed in HistoryTest/benchmarks/sources.csv
    index                     regenerate HistoryTest/benchmarks/INDEX.md and INDEX.csv
    verify                    check every entry: manifest hashes, ZIP integrity and member names, index files

Inputs / outputs and trust boundaries
    Reads HistoryTest/runs/<id>/ (already redacted by history_test.py) and optional files the caller names
    (metrics JSON, raw logs). Writes only inside HistoryTest/benchmarks/<id>/. Raw files given by the caller are
    untrusted text: they are redacted with history_test.redact() before they go into raw.zip.

Security controls
    - CWE-22 / CWE-73: benchmark ids and ZIP member names are allow-listed; every output path is checked to stay
      inside the archive folder; `verify` rejects ZIP members with absolute paths, drive letters or `..`
      (zip-slip) so extracting raw.zip can never write outside the target folder.
    - CWE-532 / CWE-200: caller-supplied raw files and every text that goes into REPORT.md pass the same
      redaction rules as HistoryTest runs; `verify` re-scans stored text and ZIP members for secrets.
    - CWE-400 / CWE-409: size caps on every read file, on each raw.zip and on the uncompressed total that
      `verify` will inflate (zip-bomb guard); regexes are bounded (no nested quantifiers, CWE-1333).
    - NIST AU-9 / AU-10 (integrity): manifest.json holds the SHA-256 of every file; ZIP entries use a fixed
      timestamp so the same input gives the same bytes (reproducible, comparable hashes).
    - CWE-78: no shell; git is not called here.

Dependencies
    Python 3.9+ standard library only (zipfile, hashlib, json, csv, re). Reuses scripts/history_test.py for
    redaction and its secret rules so both archives apply one rule set. No third-party packages (CLAUDE.md s2:
    minimise dependencies).
"""

import argparse
import csv
import hashlib
import importlib.util
import io
import json
import os
import re
import sys
import time
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HIST = os.path.join(ROOT, "HistoryTest")
BENCH = os.path.join(HIST, "benchmarks")
SCHEMA = 1

# SECURITY: load the sibling recorder by absolute path (never from the current directory, CWE-427) so the
# redaction rules, id pattern and secret checks are the same objects HistoryTest uses.
_spec = importlib.util.spec_from_file_location("history_test", os.path.join(ROOT, "scripts", "history_test.py"))
ht = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ht)
# BENCH-4: the standard metrics file every harness can write (same checks as the writers).
_spec_bm = importlib.util.spec_from_file_location("bench_metrics", os.path.join(ROOT, "scripts", "bench_metrics.py"))
bm = importlib.util.module_from_spec(_spec_bm)
_spec_bm.loader.exec_module(bm)

ID_RE = ht.ID_RE
CATEGORIES = ("token-speed", "prefill-latency", "disk-throughput", "sweep", "quality-speed", "memory", "media-speed",
              "gpu", "other")
INDEX_COLUMNS = ("bench_id", "date_utc", "category", "area", "machine", "provenance", "verdict", "headline", "metrics",
                 "raw_zip", "title")
# AR-11 (Arena arena-nexus-engine ch.37 P0): every entry says where its numbers come from, so a simulated or
# imported number is never read as a measurement of this engine. Entries made before the label say "unlabelled".
PROVENANCES = ("measured", "simulated", "imported")
PROVENANCE_TEXT = {
    "measured": "measured: the numbers come from the source run, executed on the machine named above",
    "simulated": "simulated: the numbers come from a model, a replay or a synthetic trace, not from running the engine",
    "imported": "imported: the numbers were produced elsewhere (another tool, paper or machine) and copied here",
}
# SECURITY: ZIP member names: relative, forward slashes, allow-listed characters, no `..` (CWE-22, zip-slip).
MEMBER_RE = re.compile(r"^(?!/)(?![A-Za-z]:)(?!.*(?:^|/)\.\.(?:/|$))[A-Za-z0-9._@+=, ()\[\]/-]{1,200}$")
MAX_READ = 8 << 20          # largest single file read for metrics or copied into raw.zip
MAX_ZIP = 6 << 20           # largest raw.zip kept in the repository (compressed)
MAX_INFLATE = 256 << 20     # largest total that verify will decompress (zip-bomb guard, CWE-409)
FIXED_TIME = (2020, 1, 1, 0, 0, 0)  # deterministic ZIP timestamps
MAX_METRICS = 200

# Metric patterns for free text. Each: (metric name, unit, regex with the number in group 1). Bounded quantifiers.
NUM = r"(\d{1,9}(?:,\d{3}){0,4}(?:\.\d{1,6})?)"
TEXT_METRICS = [
    ("tokens_per_s", "tok/s", re.compile(NUM + r"\s{0,2}(?:tok/s|tokens/s|tokens per second|t/s)\b(?!\s{0,2}(?:=|:|per\b))", re.I)),
    ("read_throughput", "GiB/s", re.compile(NUM + r"\s{0,2}GiB/s", re.I)),
    ("read_throughput", "GB/s", re.compile(NUM + r"\s{0,2}GB/s")),
    ("read_throughput", "MiB/s", re.compile(NUM + r"\s{0,2}MiB/s", re.I)),
    ("read_throughput", "MB/s", re.compile(NUM + r"\s{0,2}MB/s")),
    ("ms_per_token", "ms/token", re.compile(NUM + r"\s{0,2}ms(?:/| per )tok(?:en)?\b", re.I)),
    ("time_to_first_token", "s", re.compile(NUM + r"\s{0,2}s to (?:the )?first token", re.I)),
    ("time_to_first_token", "ms", re.compile(r"(?:TTFT|first[- ]token(?: latency)?)\D{0,12}" + NUM + r"\s{0,2}ms",
                                             re.I)),
    ("speedup", "x", re.compile(NUM + r"\s{0,1}(?:x|×)\s(?:faster|speed-?up|the speed)", re.I)),
    # Power and energy only next to a word that says so (llama.cpp prints "0.00.382.846 W" as a log level).
    ("power", "W", re.compile(r"(?:power|draw|watts?)\D{0,20}?" + NUM + r"\s{0,1}W\b(?! ?h)", re.I)),
    ("energy", "Wh", re.compile(r"(?:energy|used|consumed)\D{0,20}?" + NUM + r"\s{0,1}k?Wh\b", re.I)),
    ("energy", "J", re.compile(r"(?:energy|used|consumed)\D{0,20}?" + NUM + r"\s{0,1}(?:J|joules?)\b(?!/)", re.I)),
    ("peak_ram", "GiB", re.compile(r"peak[^.\n]{0,40}?" + NUM + r"\s{0,1}GiB", re.I)),
]
# Metric keys in JSON / JSONL results (lower-cased key must match).
JSON_KEY_RE = re.compile(r"(tok(?:en)?s?_per_s(?:ec(?:ond)?)?|tok/s|tps|gib_per_s|mib_per_s|ttft(?:_ms|_s)?|first_token(?:_ms|_s)?"
                         r"|ms_per_tok(?:en)?|wall_s|prefill_s|decode_s|read_ms|joules?|energy\w{0,10}|watts?"
                         # DIAG-3: `nexus-ollama energy-measure` reports (energy_j above, plus these two).
                         r"|joules_per_tok(?:en)?|avg_power_w"
                         r"|peak_\w{0,20}bytes|speedup)$")

# Units for keys whose name does not say it plainly (DIAG-3 energy reports).
JSON_KEY_UNITS = {"energy_j": "J", "joules_per_token": "J/token", "avg_power_w": "W", "wall_s": "s"}


def die(msg, code=2):
    """Print an error and exit. Messages name paths and ids only, never file content (CWE-209)."""
    print("bench_archive: " + msg, file=sys.stderr)
    raise SystemExit(code)


def inside(base, path):
    """True when `path` resolves inside `base` (SECURITY: output confinement, CWE-22 / CWE-73)."""
    base, path = os.path.realpath(base), os.path.realpath(path)
    return path == base or path.startswith(base + os.sep)


def read_text(path, limit=MAX_READ):
    """Read a UTF-8 text file up to `limit` bytes; '' for binary, missing or oversized files (CWE-400)."""
    try:
        if os.path.islink(path) or os.path.getsize(path) > limit:  # SECURITY: no symlink follow (CWE-59)
            return ""
        with open(path, "rb") as f:
            data = f.read(limit)
    except OSError:
        return ""
    return data.decode("utf-8") if ht.is_text(data) else ""


def sections(run_md):
    """Split a RUN.md into {heading: body} by `## ` headings (the layout history_test.py writes)."""
    out, cur, buf = {}, "_head", []
    for line in run_md.splitlines():
        if line.startswith("## "):
            out[cur] = "\n".join(buf).strip()
            cur, buf = line[3:].strip(), []
        else:
            buf.append(line)
    out[cur] = "\n".join(buf).strip()
    return out


def section(secs, prefix):
    """Body of the first section whose heading starts with `prefix` ('' when absent)."""
    for k, v in secs.items():
        if k.lower().startswith(prefix.lower()):
            return v
    return ""


def num(s):
    """Parse a number written with thousands commas; None when it is not a finite number."""
    try:
        v = float(s.replace(",", ""))
    except ValueError:
        return None
    return v if v == v and abs(v) != float("inf") else None


# `key=value` pairs in log lines, e.g. `ttft_ms=210413.51 tok/s=0.02` (bounded key length).
KV_RE = re.compile(r"(?<![\w/])([A-Za-z][A-Za-z0-9_/]{0,40})=(-?\d{1,12}(?:\.\d{1,6})?)(?![\d.])")


def text_metrics(text, source):
    """Find metrics in free text. Returns rows {name, value, unit, context, source}; context is one trimmed line.

    Two passes per line: `key=value` pairs whose key names a metric (log lines), then the unit patterns of
    TEXT_METRICS for prose; a number already taken as a `key=value` value is not read again as prose.
    """
    rows = []
    for line in text.splitlines():
        taken = set()
        for m in KV_RE.finditer(line):
            if JSON_KEY_RE.search(m.group(1).lower()):
                v = num(m.group(2))
                if v is not None:
                    taken.add(m.start(2))
                    rows.append({"name": m.group(1).lower().replace("/", "_per_"), "value": v, "unit": "",
                                 "context": line.strip()[:220], "source": source})
        for name, unit, pat in TEXT_METRICS:
            for m in pat.finditer(line):
                v = num(m.group(1))
                if v is None or m.start(1) in taken:
                    continue
                ctx = line.strip()
                if len(ctx) > 220:  # keep the part around the match readable
                    a = max(0, m.start() - 100)
                    ctx = ("..." if a else "") + line[a:a + 220].strip() + "..."
                rows.append({"name": name, "value": v, "unit": unit, "context": ctx, "source": source})
                if len(rows) >= MAX_METRICS:
                    return rows
    return rows


def json_metrics(obj, source, prefix="", rows=None, depth=0):
    """Walk parsed JSON and collect numeric fields whose key names a performance metric (bounded depth/count)."""
    rows = [] if rows is None else rows
    if depth > 12 or len(rows) >= MAX_METRICS:
        return rows
    if isinstance(obj, dict):
        for k, v in list(obj.items())[:500]:
            key = str(k)[:60]
            path = (prefix + "." + key) if prefix else key
            if isinstance(v, (int, float)) and not isinstance(v, bool) and JSON_KEY_RE.search(key.lower()):
                if v == v and abs(v) != float("inf"):
                    rows.append({"name": key.lower(), "value": float(v), "unit": JSON_KEY_UNITS.get(key.lower(), ""),
                                 "context": path[:200],
                                 "source": source})
            elif isinstance(v, (dict, list)):
                json_metrics(v, source, path, rows, depth + 1)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:200]):
            json_metrics(v, source, "%s[%d]" % (prefix, i), rows, depth + 1)
    return rows


def file_metrics(path, rel):
    """Metrics from one result or log file: JSON, JSONL or text."""
    text = read_text(path)
    if not text:
        return []
    if rel.endswith(".json"):
        try:
            obj = json.loads(text)
        except ValueError:
            return text_metrics(text, rel)
        # BENCH-4: a standard metrics file gives its rows as they are (names, units, context), re-checked.
        std = bm.read_rows(obj)
        if std is not None:
            return [dict(r, source=rel) for r in std[:MAX_METRICS]]
        return json_metrics(obj, rel)
    if rel.endswith(".jsonl"):
        rows = []
        for line in text.splitlines()[:2000]:
            try:
                json_metrics(json.loads(line), rel, "", rows)
            except ValueError:
                continue
            if len(rows) >= MAX_METRICS:
                break
        return rows
    return text_metrics(text, rel)


def run_files(folder):
    """Relative paths of the files of a run folder (forward slashes), sorted."""
    return [p for p in ht.list_files(folder) if p != "manifest.json"]


def collect_metrics(folder):
    """All metrics of a recorded run: RUN.md text first, then results/ and logs/ files, de-duplicated."""
    rows = text_metrics(read_text(os.path.join(folder, "RUN.md")), "RUN.md")
    for rel in run_files(folder):
        if rel.startswith(("results/", "logs/", "artifacts/")) and rel.endswith((".json", ".jsonl", ".txt", ".md",
                                                                                  ".csv", ".log")):
            rows += file_metrics(os.path.join(folder, *rel.split("/")), rel)
        if len(rows) >= MAX_METRICS:
            break
    seen, out = set(), []
    for r in rows:
        key = (r["name"], r["value"], r["unit"], r["source"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out[:MAX_METRICS]


def build_zip(members):
    """Build raw.zip bytes from [(name, bytes)]: DEFLATE level 9, fixed timestamps, sorted names (reproducible).

    Security: names are checked against MEMBER_RE (zip-slip, CWE-22) before they are written.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name, data in sorted(members):
            if not MEMBER_RE.match(name):
                die("refusing ZIP member name: %r" % name[:80])
            info = zipfile.ZipInfo(name, date_time=FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16  # plain read/write file, never executable or a symlink
            z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    return buf.getvalue()


def zip_members_from_run(folder):
    """Raw members for a backfilled entry: the source run's RUN.md, command, environment, results, logs, artifacts.

    HistoryTest runs are already redacted, so the bytes are copied as stored (their hashes stay comparable).
    """
    members = []
    for rel in run_files(folder):
        full = os.path.join(folder, *rel.split("/"))
        if os.path.islink(full) or os.path.getsize(full) > MAX_READ:
            continue
        with open(full, "rb") as f:
            members.append(("run/" + rel, f.read()))
    return members


def zip_members_from_files(paths, redact_words):
    """Raw members from caller-given files or folders; text is redacted, binary files over 1 MiB are skipped."""
    members, skipped = [], []
    for p in paths or []:
        p = os.path.abspath(p)
        items = []
        if os.path.isdir(p):
            for dirpath, dirnames, filenames in os.walk(p):
                dirnames[:] = sorted(d for d in dirnames if d not in ht.SKIP_DIRS)
                for fn in sorted(filenames):
                    full = os.path.join(dirpath, fn)
                    items.append((full, os.path.basename(p) + "/" + os.path.relpath(full, p).replace(os.sep, "/")))
        elif os.path.isfile(p):
            items.append((p, os.path.basename(p)))
        else:
            die("raw input not found: %s" % p)
        for full, rel in items:
            name = "raw/" + rel
            # SECURITY: secrets and model weights are never archived (CWE-312); odd names are skipped (CWE-22).
            if (os.path.islink(full) or ht.SKIP_FILE_RE.search(os.path.basename(full))
                    or ht.WEIGHTS_RE.search(full) or not MEMBER_RE.match(name)):
                skipped.append(rel)
                continue
            if os.path.getsize(full) > MAX_READ:
                skipped.append(rel + " (over %d MiB)" % (MAX_READ >> 20))
                continue
            with open(full, "rb") as f:
                data = f.read()
            if ht.is_text(data):
                clean, _ = ht.redact(data.decode("utf-8"), redact_words)
                data = clean.encode("utf-8")
            elif len(data) > 1 << 20:
                skipped.append(rel + " (binary over 1 MiB)")
                continue
            members.append((name, data))
    return members, skipped


def headline(metrics):
    """Short headline: the best tokens/s and read throughput found, for the index table."""
    parts = []
    tps = [m["value"] for m in metrics if m["name"] in ("tokens_per_s", "tokens_per_second", "tok_per_s")]
    if tps:
        parts.append("up to %s tok/s" % fmt(max(tps)))
    gib = [m["value"] for m in metrics if m["unit"] == "GiB/s" or m["name"] == "gib_per_s"]
    if gib:
        parts.append("up to %s GiB/s read" % fmt(max(gib)))
    ttft = [m for m in metrics if m["name"] == "time_to_first_token"]
    if ttft:
        parts.append("first token %s %s" % (fmt(ttft[0]["value"]), ttft[0]["unit"]))
    if any(m["name"] in ("energy", "power") or m["name"].startswith(("joule", "watt", "energy")) for m in metrics):
        parts.append("energy recorded")
    return "; ".join(parts) or "see report"


def fmt(v):
    """Format a number compactly (integers without a decimal point)."""
    return ("%d" % v) if float(v).is_integer() else ("%.3g" % v if abs(v) < 100 else "%.1f" % v)


def md_cell(text):
    """Make text safe for one Markdown table cell (no pipes or line breaks)."""
    return str(text).replace("|", "/").replace("\n", " ").strip()


def report_md(entry, secs, env_md, cmd_txt, metrics, zip_list, extra):
    """Write the REPORT.md text for one benchmark entry (plain English, every section always present)."""
    e = entry
    src = "../../runs/%s/RUN.md" % e["source_run"]
    L = ["# %s - %s" % (e["bench_id"], e["title"]), "",
         "- **Category:** %s" % e["category"],
         "- **Date (UTC):** %s" % e["date_utc"],
         "- **Machine:** %s" % e["machine"],
         "- **Provenance:** %s" % PROVENANCE_TEXT.get(e.get("provenance", ""), "unlabelled"),
         "- **Commit / branch:** %s / %s" % (e["commit"] or "not recorded", e["branch_or_pr"] or "not recorded"),
         "- **Verdict of the source run:** %s" % e["verdict"],
         "- **Source run (full record):** [%s](%s)" % (e["source_run"], src),
         "- **Entry made:** %s by `scripts/bench_archive.py %s`" % (e["made_utc"], e["made_by"]),
         "", "## Summary in plain words", "",
         section(secs, "Results") or "The source run recorded no results text.", "",
         "## What was measured and why", "",
         section(secs, "What was tested") or "Not recorded.", "",
         "## Setup", "",
         section(secs, "How it was run") or "Not recorded.", "",
         "### Environment", "", env_md.strip() or "Not recorded.", ""]
    if cmd_txt.strip():
        cmd = cmd_txt.strip()
        if len(cmd) > 4000:
            cmd = cmd[:4000] + "\n... (shortened; the full text is in raw.zip)"
        L += ["### Commands", "", "```", cmd.replace("```", "'''"), "```", ""]
    L += ["## Key measurements", ""]
    if metrics:
        L += ["Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each "
              "number with its context: a row is a measurement the run reported, not a verified claim.", "",
              "| Metric | Value | Unit | Where | Context |", "|---|---|---|---|---|"]
        for m in metrics[:80]:
            L.append("| %s | %s | %s | %s | %s |" % (md_cell(m["name"]), fmt(m["value"]), md_cell(m["unit"]),
                                                     md_cell(m["source"]), md_cell(m["context"])[:200]))
        if len(metrics) > 80:
            L.append("")
            L.append("%d more rows are in `metrics.json`." % (len(metrics) - 80))
    else:
        L.append("No numbers were found automatically; read the summary above and the raw data.")
    L += ["", "## Efficiency review", "",
          "Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in "
          "`NOTES.md`; never rewrite this report.", "",
          "- **Energy:** %s" % (extra.get("energy") or (
              "recorded, see the measurements above" if any(
                  m["name"] in ("energy", "power") or m["name"].startswith(("joule", "watt", "energy", "avg_power"))
                  for m in metrics)
              else "not measured in this run (no wall-power or RAPL reading). Measure it with "
                   "`nexus-ollama energy-measure --out results/energy.json -- <command>` (Linux RAPL, when "
                   "readable) or pass a wall-meter reading with --energy (DIAG-3).")),
          "- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, "
          "threads)? Compare with the newest entry of the same category in `INDEX.md`.",
          "- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? "
          "Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).",
          "- **Memory:** peak RAM against the budget; any paging to the system drive?",
          "- **Reproducibility:** same commit, same model file hash, same machine class?", ""]
    if extra.get("analysis"):
        L += ["### Analysis given when the entry was made", "", extra["analysis"].strip(), ""]
    L += ["## Failures and caveats", "", section(secs, "Failures") or "None recorded.", "",
          "## Raw data", ""]
    if zip_list:
        L += ["`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):", "",
              "| Member | Bytes | SHA-256 |", "|---|---|---|"]
        for name, size, digest in zip_list:
            L.append("| `%s` | %d | `%s` |" % (md_cell(name), size, digest[:16]))
    else:
        L.append("No raw.zip: the raw data is larger than the archive cap or was not given; it stays in the "
                 "source run folder.")
    if extra.get("skipped"):
        L += ["", "Not archived: " + ", ".join(md_cell(s) for s in extra["skipped"][:40])]
    L += ["", "## How to reproduce", "", section(secs, "How to reproduce") or "See the source run.", "",
          "Check this entry: `python3 scripts/bench_archive.py verify %s`" % e["bench_id"], ""]
    return "\n".join(L)


def env_of(folder):
    """environment.md of a run, minus its first heading line."""
    text = read_text(os.path.join(folder, "environment.md"))
    return "\n".join(l for l in text.splitlines() if not l.startswith("# "))


def make_entry(run_id, category, made_by, metrics_file=None, raw=None, analysis="", energy="", redact_words=(),
               include_run=True, force=False, provenance="measured"):
    """Create HistoryTest/benchmarks/<run_id>/ from a recorded run. Returns the entry dict.

    Args: run_id (HistoryTest run id, allow-listed); category (one of CATEGORIES); made_by ('add' or 'backfill');
          metrics_file (optional JSON list/object of metrics from the caller); raw (optional files/folders);
          analysis/energy (optional plain text); include_run (copy the run's files into raw.zip);
          provenance (one of PROVENANCES; AR-11 label, default "measured").
    Security: provenance is allow-listed (CWE-20); run_id must match ID_RE, so the folder name cannot escape BENCH (CWE-22); an existing entry is
              never overwritten unless `force` (append-only record, NIST AU-9).
    """
    if not ID_RE.match(run_id or ""):
        die("not a HistoryTest run id: %r" % str(run_id)[:80])
    if category not in CATEGORIES:
        die("category must be one of: " + ", ".join(CATEGORIES))
    src = os.path.join(HIST, "runs", run_id)
    doc = ht.load_manifest(src)
    if not doc:
        die("run not found or has no manifest: " + run_id)
    out = os.path.join(BENCH, run_id)
    if not inside(BENCH, out):
        die("output path escapes the archive")
    if os.path.exists(out) and not force:
        die("entry exists (append-only): " + run_id)
    if provenance not in PROVENANCES:  # SECURITY: allow-listed label (CWE-20)
        die("provenance must be one of " + ", ".join(PROVENANCES))
    run = doc["run"]
    secs = sections(read_text(os.path.join(src, "RUN.md")))
    metrics = collect_metrics(src)
    if metrics_file:
        try:
            given = json.loads(read_text(metrics_file) or "null")
        except ValueError:
            die("metrics file is not JSON")
        given = given.get("metrics", given) if isinstance(given, dict) else given
        if not isinstance(given, list):
            die("metrics file must be a list of {name, value, unit, context}")
        for g in given[:MAX_METRICS]:
            if isinstance(g, dict) and isinstance(g.get("value"), (int, float)) and not isinstance(g["value"], bool):
                ctx, _ = ht.redact(str(g.get("context", ""))[:200], redact_words)
                metrics.insert(0, {"name": str(g.get("name", "metric"))[:60], "value": float(g["value"]),
                                   "unit": str(g.get("unit", ""))[:20], "context": ctx, "source": "metrics file"})
    members = zip_members_from_run(src) if include_run else []
    extra_members, skipped = zip_members_from_files(raw, redact_words)
    members += extra_members
    zip_bytes = build_zip(members) if members else b""
    if len(zip_bytes) > MAX_ZIP:
        skipped = skipped + ["raw.zip (%.1f MiB compressed, over the %d MiB cap; raw data stays in the source run)"
                             % (len(zip_bytes) / 1048576.0, MAX_ZIP >> 20)]
        zip_bytes = b""
    zip_list = [(n, len(d), hashlib.sha256(d).hexdigest()) for n, d in sorted(members)] if zip_bytes else []
    entry = {"bench_id": run_id, "source_run": run_id, "title": run.get("title", "")[:200], "category": category,
             "area": run.get("area", ""), "date_utc": run.get("date_utc", ""), "machine": ht.MACHINES.get(
                 run.get("machine"), run.get("machine", "")), "commit": run.get("commit", ""),
             "branch_or_pr": run.get("branch_or_pr", ""), "verdict": run.get("verdict", ""),
             "made_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "made_by": made_by,
             "provenance": provenance}
    cmd = read_text(os.path.join(src, "command.txt"))
    report = report_md(entry, secs, env_of(src), cmd, metrics, zip_list,
                       {"analysis": analysis, "energy": energy, "skipped": skipped})
    report, _ = ht.redact(report, redact_words)  # SECURITY: final scrub of everything written (CWE-532)
    os.makedirs(out, exist_ok=True)
    files = {"REPORT.md": report.encode("utf-8"),
             "metrics.json": (json.dumps({"schema": SCHEMA, "entry": entry, "headline": headline(metrics),
                                          "energy_measured": any(m["name"] in ("energy", "power") for m in metrics),
                                          "metrics": metrics}, indent=1, sort_keys=True) + "\n").encode("utf-8")}
    if zip_bytes:
        files["raw.zip"] = zip_bytes
    for name, data in files.items():
        with open(os.path.join(out, name), "wb") as f:
            f.write(data)
    manifest = {"schema": SCHEMA, "algorithm": "sha256", "bench_id": run_id,
                "source_run_manifest_sha256": ht.sha256_file(os.path.join(src, "manifest.json")),
                "files": {n: {"bytes": len(d), "sha256": hashlib.sha256(d).hexdigest()} for n, d in files.items()}}
    with open(os.path.join(out, "manifest.json"), "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    return entry


def entries():
    """Ids of all benchmark entries, oldest first."""
    if not os.path.isdir(BENCH):
        return []
    return sorted(d for d in os.listdir(BENCH) if ID_RE.match(d) and os.path.isdir(os.path.join(BENCH, d)))


def write_index():
    """Regenerate INDEX.csv and INDEX.md from the entry folders (newest first). Never hand-edit them."""
    rows = []
    for bid in entries():
        try:
            with open(os.path.join(BENCH, bid, "metrics.json"), encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, ValueError):
            continue
        e = doc.get("entry", {})
        rows.append({"bench_id": bid, "date_utc": e.get("date_utc", ""), "category": e.get("category", ""),
                     "area": e.get("area", ""), "machine": e.get("machine", ""),
                     "provenance": e.get("provenance", "unlabelled"), "verdict": e.get("verdict", ""),
                     "headline": doc.get("headline", ""), "metrics": len(doc.get("metrics", [])),
                     "raw_zip": "yes" if os.path.isfile(os.path.join(BENCH, bid, "raw.zip")) else "no",
                     "title": e.get("title", "")})
    rows.sort(key=lambda r: r["bench_id"], reverse=True)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=INDEX_COLUMNS, lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    csv_text = buf.getvalue()
    cats = {}
    for r in rows:
        cats[r["category"]] = cats.get(r["category"], 0) + 1
    md = ["# Benchmark index", "",
          "Generated by `python3 scripts/bench_archive.py index`; do not edit by hand. Rules and layout: "
          "[README.md](README.md). %d entries: %s." % (len(rows), ", ".join("%s %d" % kv for kv in sorted(
              cats.items()))), "",
          "| Entry | Category | Machine | Provenance | Verdict | Headline | Raw | Title |",
          "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        md.append("| [%s](%s/REPORT.md) | %s | %s | %s | %s | %s | %s | %s |" % (
            r["bench_id"], r["bench_id"], r["category"], md_cell(r["machine"]), r["provenance"], r["verdict"],
            md_cell(r["headline"]),
            r["raw_zip"], md_cell(r["title"])[:120]))
    md_text = "\n".join(md) + "\n"
    return csv_text, md_text


def verify_entry(bid):
    """Check one entry: manifest hashes, no extra files, ZIP integrity, safe member names, inflate cap, secrets."""
    folder = os.path.join(BENCH, bid)
    problems = []
    try:
        with open(os.path.join(folder, "manifest.json"), encoding="utf-8") as f:
            man = json.load(f)
        want = man["files"]
    except (OSError, ValueError, KeyError, TypeError):
        return ["manifest.json missing or unreadable"]
    have = sorted(n for n in os.listdir(folder) if n not in ("manifest.json", "NOTES.md"))
    for n in sorted(set(want) - set(have)):
        problems.append("missing: " + n)
    for n in sorted(set(have) - set(want)):
        problems.append("not in the manifest: " + n)
    for n in sorted(set(want) & set(have)):
        full = os.path.join(folder, n)
        if os.path.islink(full):
            problems.append("symlink: " + n)
            continue
        if ht.sha256_file(full) != want[n].get("sha256"):
            problems.append("changed: " + n)
        if n.endswith((".md", ".json")):
            hits = ht.hard_hits(read_text(full, 64 << 20))
            if hits:
                problems.append("looks like a secret (%s): %s" % (", ".join(hits), n))
    src_man = os.path.join(HIST, "runs", bid, "manifest.json")
    if not os.path.isfile(src_man):
        problems.append("source run is missing: " + bid)
    elif ht.sha256_file(src_man) != man.get("source_run_manifest_sha256"):
        problems.append("the source run's manifest changed after this entry was made")
    zpath = os.path.join(folder, "raw.zip")
    if os.path.isfile(zpath):
        problems += verify_zip(zpath)
    return problems


def verify_zip(zpath):
    """Integrity and safety of raw.zip (CRC check, zip-slip names, symlink members, zip-bomb cap, secrets)."""
    problems = []
    if os.path.getsize(zpath) > MAX_ZIP:
        problems.append("raw.zip is over the %d MiB cap" % (MAX_ZIP >> 20))
    try:
        with zipfile.ZipFile(zpath) as z:
            infos = z.infolist()
            total = sum(i.file_size for i in infos)
            if total > MAX_INFLATE:  # SECURITY: refuse to inflate a zip bomb (CWE-409)
                return problems + ["raw.zip would inflate to %d bytes (cap %d)" % (total, MAX_INFLATE)]
            for i in infos:
                if not MEMBER_RE.match(i.filename) or i.filename.endswith("/"):
                    problems.append("unsafe ZIP member name: %r" % i.filename[:80])
                    continue
                if (i.external_attr >> 16) & 0o170000 == 0o120000:  # SECURITY: symlink member (CWE-59)
                    problems.append("symlink ZIP member: " + i.filename)
                    continue
                data = z.read(i)  # CRC-32 is checked by zipfile on read
                if ht.is_text(data):
                    hits = ht.hard_hits(data.decode("utf-8"))
                    if hits:
                        problems.append("looks like a secret (%s): raw.zip:%s" % (", ".join(hits), i.filename))
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
        problems.append("raw.zip is not a valid ZIP file (%s)" % type(exc).__name__)
    return problems


def read_sources(path):
    """Read sources.csv rows: run_id, category, reason. Lines starting with # are comments."""
    rows = []
    with open(path, encoding="utf-8", newline="") as f:
        for r in csv.reader(l for l in f if l.strip() and not l.startswith("#")):
            if len(r) >= 2 and r[0] != "run_id":
                rows.append((r[0].strip(), r[1].strip(), (r[2].strip() if len(r) > 2 else "")))
    return rows


def looks_like_benchmark(folder, run):
    """Heuristic for `candidates`: an eval/manual/other run whose text or results report speed numbers."""
    if run.get("kind") in ("unit", "scan", "build"):
        return False
    text = read_text(os.path.join(folder, "RUN.md"))
    return bool(re.search(r"tok/s|tokens/s|GiB/s|ms/token|first token|speed|benchmark|throughput|latency", text, re.I))


def cmd_candidates(args):
    """`candidates`: print run ids that look like benchmarks, with kind and title, as CSV."""
    for rid in ht.run_ids(HIST):
        folder = os.path.join(HIST, "runs", rid)
        doc = ht.load_manifest(folder)
        if doc and looks_like_benchmark(folder, doc["run"]):
            print("%s,%s,%s" % (rid, doc["run"].get("kind"), md_cell(doc["run"].get("title", ""))[:100]))
    return 0


def cmd_add(args):
    """`add`: one entry from a recorded run."""
    e = make_entry(args.from_run, args.category, "add", args.metrics, args.raw, args.analysis, args.energy,
                   args.redact or (), not args.no_run_files, args.force, args.provenance)
    csv_text, md_text = write_index()
    _write_index_files(csv_text, md_text)
    print("added " + e["bench_id"])
    return 0


def cmd_backfill(args):
    """`backfill`: entries for every run in sources.csv that has none yet."""
    made = 0
    for rid, cat, _ in read_sources(args.sources):
        if os.path.isdir(os.path.join(BENCH, rid)):
            continue
        make_entry(rid, cat, "backfill")
        made += 1
        print("added " + rid)
    _write_index_files(*write_index())
    print("%d entr%s added" % (made, "y" if made == 1 else "ies"))
    return 0


def _write_index_files(csv_text, md_text):
    """Write INDEX.csv and INDEX.md with LF line ends."""
    os.makedirs(BENCH, exist_ok=True)
    for name, text in (("INDEX.csv", csv_text), ("INDEX.md", md_text)):
        with open(os.path.join(BENCH, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)


def cmd_index(args):
    """`index`: regenerate the index files."""
    _write_index_files(*write_index())
    print("index written: %d entries" % len(entries()))
    return 0


def cmd_verify(args):
    """`verify`: check entries (all by default) and the index files. Exit 1 on any problem."""
    ids = args.ids or entries()
    bad = 0
    for bid in ids:
        if not ID_RE.match(bid):
            die("not an entry id: %r" % bid[:80])
        problems = verify_entry(bid)
        if problems:
            bad += 1
            print("FAIL " + bid)
            for p in problems[:30]:
                print("     " + p)
        elif not args.quiet:
            print("ok   " + bid)
    if not args.ids:
        csv_text, md_text = write_index()
        try:
            with open(os.path.join(BENCH, "INDEX.csv"), encoding="utf-8") as f:
                same = f.read() == csv_text
            with open(os.path.join(BENCH, "INDEX.md"), encoding="utf-8") as f:
                same = same and f.read() == md_text
        except OSError:
            same = not ids
        if not same:
            bad += 1
            print("FAIL INDEX.csv or INDEX.md does not match the entries: run `bench_archive.py index`")
    print("%d entr%s checked, %d problem group(s)" % (len(ids), "y" if len(ids) == 1 else "ies", bad))
    return 1 if bad else 0


def parser():
    """Command line parser (every option is documented in docs/commands/bench-archive.md)."""
    p = argparse.ArgumentParser(prog="bench_archive.py", description="Benchmark archive in HistoryTest/benchmarks/.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("candidates", help="list recorded runs that look like benchmarks")
    a = sub.add_parser("add", help="make one entry from a recorded run")
    a.add_argument("--from-run", required=True, help="HistoryTest run id")
    a.add_argument("--category", required=True, choices=CATEGORIES)
    a.add_argument("--metrics", help="JSON file: list of {name, value, unit, context}")
    a.add_argument("--raw", action="append", help="extra raw file or folder for raw.zip (repeatable; redacted)")
    a.add_argument("--analysis", default="", help="plain-text analysis for the report")
    a.add_argument("--energy", default="", help="how energy was measured, or why it was not")
    a.add_argument("--redact", action="append", help="extra word to blank, e.g. a machine name (repeatable)")
    a.add_argument("--no-run-files", action="store_true", help="do not copy the source run's files into raw.zip")
    a.add_argument("--force", action="store_true", help="replace an existing entry (breaks append-only; avoid)")
    a.add_argument("--provenance", default="measured", choices=PROVENANCES,
                   help="where the numbers come from: measured (default), simulated or imported")
    b = sub.add_parser("backfill", help="make entries for every run in sources.csv")
    b.add_argument("--sources", default=os.path.join(BENCH, "sources.csv"))
    sub.add_parser("index", help="regenerate INDEX.md and INDEX.csv")
    v = sub.add_parser("verify", help="check entries and index files")
    v.add_argument("ids", nargs="*")
    v.add_argument("--quiet", action="store_true")
    return p


def main(argv=None):
    """Entry point. Exit codes: 0 ok, 1 verify found problems, 2 usage or input error."""
    args = parser().parse_args(argv)
    return {"candidates": cmd_candidates, "add": cmd_add, "backfill": cmd_backfill, "index": cmd_index,
            "verify": cmd_verify}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
