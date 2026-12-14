#!/usr/bin/env python3
# =============================================================================
# File: scripts/research/nti73_token_gate.py
# Purpose: The NTI-73 gate (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): "counts match the runtime's prompt
#          token count on 3 models". For each model it checks, against a running NEXUS runtime:
#            1. prompt rule: POST /v1/nexus/tokens/count with add_special=true gives, for every probe text, the same
#               number as `usage.prompt_tokens` of POST /v1/completions with that text as the prompt;
#            2. batch rule: one batched count (add_special=false) equals the texts counted one by one;
#            3. pack rule: `nexus pack DIR --tokenizer MODEL` lists, for every file it did not change (no redaction,
#               no signatures), the same count the route gives for the file's bytes, and its header total is the sum
#               of its rows; the 4-characters estimate's error against the exact count is reported.
# Inputs:  --base (loopback runtime URL), --model (repeatable), --nexus (the `nexus` CLI binary), --pack-dir (a
#          folder to pack, repeatable), --out (report JSON path, a new file). NEXUS_API_KEY (optional) from the
#          environment.
# Outputs: the report JSON (numbers, model names, relative file paths; no probe text beyond the fixed list below)
#          and a one-line verdict on stdout. Exit 0 = gate met, 1 = gate not met, 2 = usage error.
# Trust boundary: the runtime's answers are parsed as JSON only; the packed folder is read as bytes.
# Security controls:
#   - Loopback-only base URL and a proxy-free opener for it, so nothing leaves this computer (CWE-918, CWE-319).
#   - The key comes only from the environment and is never printed or written (CWE-532, CWE-214).
#   - `nexus` runs with an argument list (no shell; CWE-78) and a bounded time; its output goes to a fresh
#     temporary folder that is removed afterwards (CWE-377).
#   - Bounded answer sizes when reading HTTP bodies (CWE-400).
# Dependencies: Python 3 standard library only.
# =============================================================================
"""NTI-73 gate: exact token counts versus the runtime's own prompt token count."""

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

# Fixed probe texts: plain prose, code, markup, numbers, whitespace runs and several scripts, so BPE (Qwen2,
# GPT-2 style) and SentencePiece (Llama) tokenizers are all exercised. Each stays short enough for a 256-token
# context (the smallest test model).
PROBES = [
    "hello there",
    "The quick brown fox jumps over the lazy dog.",
    "fn main() {\n    println!(\"{}\", 2 + 2);\n}\n",
    "def add(a, b):\n\treturn a + b  # tab indent\n",
    '{"name": "pack", "files": [1, 2, 3], "ok": true}',
    "| File | Tokens |\n|---|---|\n| src/lib.rs | 42 |\n",
    "Numbers: 3.14159, 1e-9, 0x1F, 1,000,000 and 2026-12-12.",
    "Leading and trailing spaces   ",
    "   indented line\n\n\nthree blank lines above",
    "Caf\u00e9 na\u00efve r\u00e9sum\u00e9 \u00fcber stra\u00dfe",
    "\u6f22\u5b57\u3068\u304b\u306a\u3001\u4e2d\u6587\u548c\ud55c\uad6d\uc5b4",
    "\u0645\u0631\u062d\u0628\u0627 \u0628\u0627\u0644\u0639\u0627\u0644\u0645",
    "Emoji \U0001F600\U0001F680 and a flag \U0001F1FA\U0001F1F8",
    "https://example.org/path?q=1&lang=en#top",
    "<div class=\"note\">Use &lt;b&gt; for bold</div>",
    "A",
]

MAX_ANSWER_BYTES = 4 * 1024 * 1024
RE_ROW = re.compile(r"^\| (.+) \| (\d+) \| (.*) \|$")
RE_HEADER = re.compile(r"(\d+) files, (\d+) tokens \(exact, tokenizer of `([^`]+)`\)")
RE_HEADER_EST = re.compile(r"(\d+) files, about (\d+) tokens")


def opener():
    """Returns a urllib opener with NO proxy: the gate only ever talks to a loopback runtime (CWE-918)."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def post(op, base, route, body, key):
    """POSTs JSON to the runtime and returns (status, parsed JSON or None).

    Security: bounded read (CWE-400); the bearer key is only put in the header, never logged.
    """
    req = urllib.request.Request(
        base + route, data=json.dumps(body).encode(), method="POST", headers={"Content-Type": "application/json"}
    )
    if key:
        req.add_header("Authorization", "Bearer " + key)
    try:
        with op.open(req, timeout=600) as r:
            raw = r.read(MAX_ANSWER_BYTES + 1)
            status = r.status
    except urllib.error.HTTPError as e:
        raw = e.read(MAX_ANSWER_BYTES + 1)
        status = e.code
    if len(raw) > MAX_ANSWER_BYTES:
        return status, None
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, None


def count(op, base, model, texts, add_special, key):
    """Counts `texts` with the route; returns the list of counts or raises RuntimeError with the status."""
    st, v = post(op, base, "/v1/nexus/tokens/count", {"model": model, "texts": texts, "add_special": add_special}, key)
    if st != 200 or not isinstance(v, dict) or not isinstance(v.get("counts"), list):
        raise RuntimeError(f"count route HTTP {st}")
    return v["counts"], v.get("tokenizer")


def prompt_rule(op, base, model, key):
    """Rule 1: route count (add_special) == /v1/completions usage.prompt_tokens for every probe."""
    rows = []
    for i, text in enumerate(PROBES):
        (n,), _ = count(op, base, model, [text], True, key)
        st, v = post(
            op, base, "/v1/completions", {"model": model, "prompt": text, "max_tokens": 1, "temperature": 0.0}, key
        )
        usage = (v or {}).get("usage", {}).get("prompt_tokens") if st == 200 else None
        rows.append({"probe": i, "route": n, "completions": usage, "status": st, "match": usage == n})
    return rows


def batch_rule(op, base, model, key):
    """Rule 2: one batched count == the same texts counted one at a time (add_special=false)."""
    batched, kind = count(op, base, model, PROBES, False, key)
    single = [count(op, base, model, [t], False, key)[0][0] for t in PROBES]
    return {"batched": batched, "single": single, "match": batched == single, "tokenizer": kind}


def run_pack(nexus, pack_dir, extra, tmp, name):
    """Runs `nexus pack` (argument list, no shell; CWE-78) into a new file in `tmp`; returns (rc, text, stderr)."""
    out = pathlib.Path(tmp) / name
    cmd = [nexus, "pack", str(pack_dir), "--no-config", "-o", str(out)] + extra
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    text = out.read_text(encoding="utf-8") if out.exists() else ""
    return p.returncode, text, p.stderr.strip()


def table_rows(md):
    """Parses the pack's File list table into [(path, tokens, notes)]."""
    rows, inside = [], False
    for line in md.splitlines():
        if line.startswith("## File list"):
            inside = True
            continue
        if inside and line.startswith("## "):
            break
        m = RE_ROW.match(line) if inside else None
        if m and m.group(1) != "File":
            rows.append((m.group(1), int(m.group(2)), m.group(3).strip()))
    return rows


def pack_rule(op, base, model, key, nexus, pack_dir, base_url):
    """Rule 3: the pack's per-file counts equal the route's counts of the unchanged files' bytes."""
    with tempfile.TemporaryDirectory(prefix="nti73-") as tmp:
        t0 = time.monotonic()
        rc, exact_md, err = run_pack(nexus, pack_dir, ["--tokenizer", model, "--endpoint", base_url], tmp, "exact.md")
        seconds = round(time.monotonic() - t0, 3)
        rc_e, est_md, _ = run_pack(nexus, pack_dir, [], tmp, "estimate.md")
    head = RE_HEADER.search(exact_md)
    rows = table_rows(exact_md)
    est = {p: n for p, n, _ in table_rows(est_md)}
    unchanged = [(p, n) for p, n, notes in rows if not notes]
    texts = [(pack_dir / p).read_text(encoding="utf-8") for p, _ in unchanged]
    route = []
    for i in range(0, len(texts), 256):
        route += count(op, base, model, texts[i : i + 256], False, key)[0]
    mismatches = [p for (p, n), r in zip(unchanged, route) if n != r]
    total = sum(n for _, n, _ in rows)
    est_total = sum(est.values())
    per_file_err = [abs(est[p] - n) / n for p, n, _ in rows if p in est and n > 0]
    return {
        "rc": rc,
        "rc_estimate": rc_e,
        "stderr_tail": err[-300:],
        "seconds": seconds,
        "files": len(rows),
        "files_checked": len(unchanged),
        "mismatches": mismatches,
        "header_ok": bool(head) and int(head.group(2)) == total and head.group(3) == model,
        "exact_total": total,
        "estimate_total": est_total,
        "estimate_total_error": round((est_total - total) / total, 4) if total else None,
        "estimate_file_error_mean": round(sum(per_file_err) / len(per_file_err), 4) if per_file_err else None,
        "estimate_file_error_max": round(max(per_file_err), 4) if per_file_err else None,
        "match": rc == 0 and bool(head) and not mismatches and bool(unchanged),
    }


def main():
    """Parses arguments, runs the three rules per model, writes the report and prints the verdict."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", required=True, help="runtime URL on this computer, e.g. http://127.0.0.1:11520")
    ap.add_argument("--model", action="append", required=True, help="model name (repeatable)")
    ap.add_argument("--nexus", required=True, help="path to the nexus CLI binary")
    ap.add_argument("--pack-dir", action="append", required=True, help="folder to pack for rule 3 (repeatable)")
    ap.add_argument("--out", required=True, help="report JSON (a new file)")
    ap.add_argument("--need", type=int, default=3, help="models that must pass (default 3)")
    a = ap.parse_args()
    u = urllib.parse.urlparse(a.base)
    # SECURITY: loopback http only; the gate never sends text off this computer (CWE-918, CWE-319).
    if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost", "::1"):
        print("--base must be http on 127.0.0.1 / localhost", file=sys.stderr)
        return 2
    base = a.base.rstrip("/")
    key = os.environ.get("NEXUS_API_KEY") or None
    op = opener()
    pack_dirs = [pathlib.Path(d).resolve() for d in a.pack_dir]
    if len(set(a.pack_dir)) != len(a.pack_dir):
        print("each --pack-dir may be given once", file=sys.stderr)
        return 2
    report = {"probes": len(PROBES), "models": {}}
    passed = 0
    for model in a.model:
        entry = {}
        try:
            entry["prompt_rule"] = prompt_rule(op, base, model, key)
            entry["batch_rule"] = batch_rule(op, base, model, key)
            # Keyed by the path as given (relative), so two folders with the same last name stay apart.
            entry["pack_rule"] = {
                given: pack_rule(op, base, model, key, a.nexus, d, base) for given, d in zip(a.pack_dir, pack_dirs)
            }
            ok = (
                all(r["match"] for r in entry["prompt_rule"])
                and entry["batch_rule"]["match"]
                and all(r["match"] for r in entry["pack_rule"].values())
            )
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            entry["error"] = str(e)[:200]
            ok = False
        entry["pass"] = ok
        passed += ok
        report["models"][model] = entry
        print(f"{model}: {'PASS' if ok else 'FAIL'}", flush=True)
    report["passed"] = passed
    report["need"] = a.need
    report["gate"] = "PASS" if passed >= a.need else "FAIL"
    # SECURITY: a new file only; an existing report is never overwritten (CWE-59).
    with open(a.out, "x", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=True)
        f.write("\n")
    print(f"gate {report['gate']}: {passed}/{len(a.model)} models (need {a.need})")
    return 0 if report["gate"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
