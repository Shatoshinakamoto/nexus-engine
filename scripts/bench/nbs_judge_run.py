#!/usr/bin/env python3
# =============================================================================
# File: scripts/bench/nbs_judge_run.py
# Purpose: NBS-13 judge runner driver: asks an open-weight judge model, served on an OpenAI-compatible endpoint
#          (nexus-runtime serve), to grade candidate answers with a nexus-bench rubric, and turns each reply into a
#          signed commit (and, for calibration items, a reveal) with `nexus-bench judge`.
#          `calibration` mode builds a GSM8K answer-correctness calibration set from pinned items: half the
#          candidate answers carry the reference answer, half a wrong number, so every gold grade is known (10 or 1).
# Inputs / trust boundaries: the items file (pinned GSM8K items from scripts/bench/nbs_adapters.py), the judge's
#          replies (UNTRUSTED text: only the parsed grade is used, by nexus-bench). The endpoint must be loopback
#          http or https (CWE-918).
# Outputs: OUT/<item>.commit.json, OUT/<item>.reveal.json, OUT/gold.jsonl, OUT/replies/<item>.txt, OUT/summary.json.
#          Text is written byte for byte (no line-end change on Windows): each signed commit holds the SHA-256 of
#          the graded answer, so two judges on different systems must see the same bytes.
# Security: CWE-78 (subprocess with argument lists, never a shell), CWE-918 (endpoint allow-list), CWE-400 (reply
#          and item caps, request timeout), CWE-22 (item ids allow-listed before they become file names).
# Dependencies: Python 3 standard library only (urllib, json, subprocess, re).
# =============================================================================
"""Drive an LLM judge through nexus-bench judge prompt / commit / reveal (NBS-13)."""

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request

ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,95}$")
MAX_REPLY = 16 * 1024


def endpoint_ok(url: str) -> bool:
    """True for https, or http to a loopback host only (SECURITY: no plain-text or internal-network calls, CWE-918)."""
    u = urllib.parse.urlparse(url)
    if u.scheme == "https":
        return bool(u.hostname)
    return u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost", "::1")


def ask(url: str, model: str, prompt: str, timeout: int) -> str:
    """Asks the judge with greedy decoding; returns at most MAX_REPLY characters of its reply."""
    body = json.dumps({"model": model, "temperature": 0, "max_tokens": 160,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/v1/chat/completions", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (scheme checked by endpoint_ok)
        data = json.loads(r.read(4 * 1024 * 1024))
    return str(data["choices"][0]["message"]["content"])[:MAX_REPLY]


def run(cmd: list) -> str:
    """Runs nexus-bench (argument list, no shell, CWE-78) and returns stdout; raises on failure."""
    # encoding: nexus-bench prints UTF-8; without it Python on Windows reads the prompt with the system code page and
    # the judge would be asked about garbled text.
    return subprocess.run(cmd, check=True, capture_output=True, text=True, encoding="utf-8").stdout


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bench", required=True, help="path of the nexus-bench binary")
    ap.add_argument("--items", required=True, help="GSM8K items.jsonl (id, question, answer)")
    ap.add_argument("--n", type=int, default=20, help="calibration items (even, 2-200)")
    ap.add_argument("--endpoint", required=True)
    ap.add_argument("--model", required=True, help="model id on the endpoint")
    ap.add_argument("--judge-cid", required=True)
    ap.add_argument("--judge-family", required=True)
    ap.add_argument("--key-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--timeout", type=int, default=300)
    a = ap.parse_args()
    if not endpoint_ok(a.endpoint) or not (2 <= a.n <= 200) or a.n % 2:
        print("error: bad endpoint or --n", file=sys.stderr)
        return 2
    os.makedirs(os.path.join(a.out, "replies"), exist_ok=False)
    items = []
    with open(a.items, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                items.append(json.loads(line))
            if len(items) >= a.n:
                break
    gold, parsed, unparsed = [], 0, 0
    for i, it in enumerate(items):
        item = str(it["id"]).lower()
        if not ID_RE.match(item):
            raise SystemExit("bad item id")
        ref = str(it["answer"]).strip()
        right = i % 2 == 0
        # A wrong answer: the reference number plus a small offset (never equal to it).
        shown = ref if right else str(int(float(ref.replace(",", ""))) + (i % 7) + 1)
        answer = f"Working through the problem step by step gives {shown}.\nThe answer is {shown}."
        d = os.path.join(a.out, "replies")
        paths = {k: os.path.join(d, f"{item}.{k}.txt") for k in ("question", "answer", "reference", "reply")}
        for k, v in (("question", it["question"]), ("answer", answer), ("reference", ref)):
            # SECURITY: newline="" writes the text as it is. The signed commit names the answer by SHA-256; with
            # Python's Windows default ("\r\n") the same answer would get another digest and the judge another
            # prompt (NIST SI-7).
            with open(paths[k], "w", encoding="utf-8", newline="") as f:
                f.write(v)
        prompt = run([a.bench, "judge", "prompt", "--rubric", "answer-correctness-v1", "--question",
                      paths["question"], "--answer", paths["answer"], "--reference", paths["reference"]])
        reply = ask(a.endpoint, a.model, prompt, a.timeout)
        with open(paths["reply"], "w", encoding="utf-8", newline="") as f:
            f.write(reply)
        base = os.path.join(a.out, item)
        try:
            run([a.bench, "judge", "commit", "--rubric", "answer-correctness-v1", "--judge-model", a.judge_cid,
                 "--judge-family", a.judge_family, "--item", item, "--answer", paths["answer"], "--reply",
                 paths["reply"], "--key-dir", a.key_dir, "--out", base + ".commit.json",
                 "--secret-out", base + ".secret.json"])
        except subprocess.CalledProcessError:
            unparsed += 1  # the judge gave no grade in the required form: counted, not guessed
            continue
        run([a.bench, "judge", "reveal", "--commit", base + ".commit.json", "--secret", base + ".secret.json",
             "--calibration", "--key-dir", a.key_dir, "--out", base + ".reveal.json"])
        parsed += 1
        gold.append({"item": item, "score": 10 if right else 1})
    with open(os.path.join(a.out, "gold.jsonl"), "w", encoding="utf-8", newline="\n") as f:
        for g in gold:
            f.write(json.dumps(g) + "\n")
    with open(os.path.join(a.out, "summary.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump({"items": len(items), "graded": parsed, "no_grade": unparsed}, f)
    print(json.dumps({"items": len(items), "graded": parsed, "no_grade": unparsed}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
