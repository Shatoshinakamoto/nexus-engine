#!/usr/bin/env python3
"""scripts/real/llamacpp_token_trace.py -- feed a NEXUS token trace to llama.cpp and compare the greedy answers.

Purpose
    A diagnostic for NRT-3 (Qwen3.5 35B-A3B wrote "42.cw" before ``</think>`` on the owner's PC). The NEXUS test
    ``crates/nexus-runtime/tests/qwen35_token_trace.rs`` writes a JSON trace: the prompt token ids, the greedy answer
    ids and the top-5 logits of every step. This script sends the same prompt ids to an already running
    ``llama-server`` (llama.cpp) with greedy settings, and writes where the two answers first differ, with both
    engines' top candidates there. llama.cpp is used only as a second opinion on the same file, never as evidence
    that NEXUS works (owner rule 2026-11-30: llama.cpp runs are mocks).

Usage
    python3 -I scripts/real/llamacpp_token_trace.py --trace nexus_trace.json --server http://127.0.0.1:8090 \
        --out compare.json

Inputs and trust boundaries
    --trace: a JSON file written by the NEXUS test (local, trusted shape is still checked: ids must be ints in
    0..2**31). --server: must be a loopback http URL (SECURITY: refuses other hosts, so prompt data never leaves the
    machine, CWE-918). The server's reply is parsed as JSON and only read, never executed.

Dependencies
    Python standard library only (json, urllib, argparse, ipaddress).
"""

import argparse
import ipaddress
import json
import sys
import urllib.parse
import urllib.request

MAX_TOKENS = 4096  # SECURITY: bounded request size (CWE-400)


def loopback_url(url: str) -> str:
    """Return ``url`` if it is plain http to a loopback address, else raise ValueError.

    Security: the trace holds a prompt; only a local server may receive it (CWE-918 SSRF, NIST SC-7).
    """
    u = urllib.parse.urlparse(url)
    if u.scheme != "http" or not u.hostname:
        raise ValueError("server must be http://127.0.0.1:<port> or http://[::1]:<port>")
    host = "127.0.0.1" if u.hostname == "localhost" else u.hostname
    if not ipaddress.ip_address(host).is_loopback:
        raise ValueError("server must be a loopback address")
    return f"http://{u.hostname if ':' not in u.hostname else '[' + u.hostname + ']'}:{u.port or 80}"


def ids(v, name: str) -> list:
    """Check that ``v`` is a list of token ids (ints in 0..2**31) no longer than MAX_TOKENS (CWE-20)."""
    if not isinstance(v, list) or len(v) > MAX_TOKENS or not all(isinstance(x, int) and 0 <= x < 2**31 for x in v):
        raise ValueError(f"{name}: not a list of token ids")
    return v


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--trace", required=True, help="JSON trace from qwen35_token_trace.rs")
    ap.add_argument("--server", default="http://127.0.0.1:8090", help="running llama-server (loopback only)")
    ap.add_argument("--out", required=True, help="comparison JSON to write")
    a = ap.parse_args()

    base = loopback_url(a.server)
    with open(a.trace, encoding="utf-8") as f:
        tr = json.load(f)
    prompt = ids(tr["prompt_ids"], "prompt_ids")
    ours = ids(tr["answer_ids"], "answer_ids")

    # Greedy, no sampling, no cache, ids in and ids out; n_probs gives llama.cpp's own top candidates per step.
    body = {
        "prompt": prompt,
        "n_predict": len(ours),
        "temperature": 0.0,
        "top_k": 1,
        "n_probs": 5,
        "cache_prompt": False,
        "return_tokens": True,
        "special": True,
    }
    req = urllib.request.Request(base + "/completion", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=7200) as r:  # nosec B310: loopback http checked above
        resp = json.load(r)
    theirs = [int(t) for t in resp.get("tokens", [])]
    probs = resp.get("completion_probabilities", [])

    first = next((i for i, (x, y) in enumerate(zip(ours, theirs)) if x != y), None)
    report = {
        "nexus_answer": tr.get("answer_text"),
        "llamacpp_answer": resp.get("content"),
        "nexus_tokens": len(ours),
        "llamacpp_tokens": len(theirs),
        "same_tokens": first is None and len(theirs) >= len(ours) - 1,
        "first_difference": first,
    }
    if first is not None:
        report["nexus_step"] = tr["steps"][first]
        report["llamacpp_step"] = probs[first] if first < len(probs) else None
    # The step where NEXUS wrote ".cw" (if any), with llama.cpp's view of the same position.
    for s in tr["steps"]:
        if "cw" in s["text"]:
            report["nexus_cw_step"] = s
            report["llamacpp_at_cw_step"] = probs[s["step"]] if s["step"] < len(probs) else None
            break
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=1, ensure_ascii=False)
    print(json.dumps({k: report[k] for k in ("same_tokens", "first_difference", "nexus_tokens", "llamacpp_tokens")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
