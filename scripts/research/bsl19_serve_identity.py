#!/usr/bin/env python3
"""BSL-19 (Basalt plan): served-answer identity, one request at a time vs many at once.

Purpose: an answer from `nexus-runtime serve` must not depend on what other users send at the same time. This tool
sends the same greedy (temperature 0) chat requests to a running server twice: first one at a time, then all at once
(and, with --reverse, all at once in reverse submit order), and compares the reply texts byte for byte. Run it
against a server started with `NEXUS_BATCHING=1` so concurrent requests really share batched forward calls.

Inputs: --endpoint (loopback URL of a running server), --model, optional --prompts FILE (one prompt per line;
built-in coding prompts otherwise). Output: one JSON summary on stdout; exit 0 when every reply matched, 1 when any
differed, 2 on usage errors.

Security: only http(s) URLs are accepted, and plain http only to loopback (prompts stay on this machine, CWE-319);
replies are bounded by --max-tokens and the request timeout (CWE-400); no API keys are read or sent; prompts are not
logged, only their index (CWE-532). Standard library only (no new dependencies).

Attribution: idea follows Basalt's tools/greedy_identity.py (commit 2b9ba7f, https://github.com/jesdga95/basalt,
MIT, Copyright (c) 2026 Jesús Gulfo); written for NEXUS, no code copied.
"""
import argparse
import concurrent.futures as cf
import ipaddress
import json
import sys
import urllib.parse
import urllib.request

DEFAULT_PROMPTS = [
    "Write a Python function that reverses a string.",
    "Write a Python function that returns the n-th Fibonacci number.",
    "Explain in two sentences what a hash table is.",
    "Write a Python function that checks whether a number is prime.",
    "List three sorting algorithms and their time complexity.",
    "Write a Python function that merges two sorted lists.",
    "def is_palindrome(s):",
    "Write a SQL query that counts rows per day in a table named events.",
]


def check_endpoint(url: str) -> str:
    """Allow-list the endpoint: http(s) only; plain http only to loopback (CWE-319)."""
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise SystemExit(2)
    if u.scheme == "http":
        host = u.hostname
        ok = host == "localhost"
        try:
            ok = ok or ipaddress.ip_address(host).is_loopback
        except ValueError:
            pass
        if not ok:
            print("plain http is allowed to loopback only", file=sys.stderr)
            raise SystemExit(2)
    return url.rstrip("/")


def ask(endpoint: str, model: str, prompt: str, max_tokens: int, timeout: int) -> str:
    """One greedy chat completion; returns the reply text."""
    body = json.dumps({
        "model": model, "temperature": 0, "max_tokens": max_tokens, "stream": False,
        "messages": [{"role": "user", "content": prompt}],
    }).encode()
    req = urllib.request.Request(endpoint + "/v1/chat/completions", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # SECURITY: endpoint allow-listed above
        data = json.loads(r.read(16 * 1024 * 1024))  # SECURITY: bounded read (CWE-400)
    return data["choices"][0]["message"]["content"]


def at_once(endpoint, model, prompts, max_tokens, timeout, order):
    """Submits every prompt at the same time (in `order`) and returns replies by prompt index."""
    out = [None] * len(prompts)
    with cf.ThreadPoolExecutor(max_workers=len(prompts)) as ex:
        futs = {ex.submit(ask, endpoint, model, prompts[i], max_tokens, timeout): i for i in order}
        for f in cf.as_completed(futs):
            out[futs[f]] = f.result()
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--endpoint", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--prompts", help="file with one prompt per line")
    ap.add_argument("--max-tokens", type=int, default=96)
    ap.add_argument("--timeout", type=int, default=1800)
    ap.add_argument("--reverse", action="store_true", help="also submit all at once in reverse order")
    a = ap.parse_args(argv)
    if not 1 <= a.max_tokens <= 4096 or not 1 <= a.timeout <= 7200:
        return 2
    endpoint = check_endpoint(a.endpoint)
    prompts = DEFAULT_PROMPTS
    if a.prompts:
        with open(a.prompts, encoding="utf-8") as f:
            prompts = [l.rstrip("\n") for l in f if l.strip()][:64]  # SECURITY: at most 64 prompts (CWE-400)
    alone = [ask(endpoint, a.model, p, a.max_tokens, a.timeout) for p in prompts]
    runs = {"together": at_once(endpoint, a.model, prompts, a.max_tokens, a.timeout, range(len(prompts)))}
    if a.reverse:
        runs["together_reversed"] = at_once(endpoint, a.model, prompts, a.max_tokens, a.timeout,
                                            range(len(prompts) - 1, -1, -1))
    summary = {"prompts": len(prompts), "max_tokens": a.max_tokens}
    ok = True
    for name, got in runs.items():
        diff = [i for i, (g, w) in enumerate(zip(got, alone)) if g != w]
        summary[name] = {"identical": len(prompts) - len(diff), "differing_prompt_indices": diff}
        ok = ok and not diff
    summary["all_identical"] = ok
    print(json.dumps(summary, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
