#!/usr/bin/env python3
"""
NEXUS example script: stream_chat.py

Purpose
    Stream one chat answer from a running NEXUS runtime using only the Python standard library
    (urllib), printing text as the runtime releases it, then the time and the number of events.

Usage
    python3 stream_chat.py [--base http://127.0.0.1:11436] [--model NAME] [--max-tokens N] "your question"

    --base        runtime address; must be http://127.0.0.1:<port> or http://localhost:<port> (default :11436)
    --model       model name (default: the first model GET /v1/models lists)
    --max-tokens  1..4096, default 128

Exit codes: 0 answered; 1 the runtime refused, could not be reached or broke off the answer; 2 bad argument.

Trust boundary
    Talks only to a loopback runtime. The answer is untrusted model output and is printed as text.

Security controls
    - CWE-918: the base URL is validated (http, loopback host, port only; no user info, path or query).
    - CWE-200: a web proxy set on this computer (http_proxy) is not used, so the question never goes through it.
    - CWE-400: socket timeout on every request; --max-tokens is range-checked.
    - CWE-117, CWE-150: control characters other than newline and tab are removed from printed output so it
      cannot rewrite the terminal (escape sequences).
    - CWE-754: an answer that ends without "[DONE]" (the runtime was stopped, for example) counts as an error, so
      another program never takes half an answer for a whole one.
Dependencies: Python 3.9+ standard library only.
"""
import argparse
import http.client
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_HOSTS = {"127.0.0.1", "localhost"}

# SECURITY: urllib would send even requests for 127.0.0.1 to a proxy named in http_proxy. The empty ProxyHandler
# switches that off, so the question stays on this computer (CWE-200).
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def checked_base(raw: str) -> str:
    """Return a safe base URL or raise ValueError. Security: loopback http only (CWE-918)."""
    u = urllib.parse.urlsplit(raw.strip())
    if u.scheme != "http" or u.hostname not in ALLOWED_HOSTS or u.username or u.password:
        raise ValueError("use http://127.0.0.1:<port> or http://localhost:<port>")
    if u.path not in ("", "/") or u.query or u.fragment:
        raise ValueError("the address must not have a path or query")
    return f"http://{u.netloc}"


def safe_text(s: str) -> str:
    """Remove terminal control characters except newline and tab (CWE-117 / CWE-150).

    SECURITY: this covers 0x00-0x1F, DEL (0x7F) and the second control range 0x80-0x9F, because some terminals
    read U+009B like the start of an escape sequence.
    """
    return "".join(ch for ch in s if ch in "\n\t" or (ch >= " " and not "\x7f" <= ch <= "\x9f"))


def main() -> int:
    ap = argparse.ArgumentParser(description="Stream a chat answer from a NEXUS runtime.")
    ap.add_argument("question")
    ap.add_argument("--base", default="http://127.0.0.1:11436")
    ap.add_argument("--model")
    ap.add_argument("--max-tokens", type=int, default=128)
    a = ap.parse_args()
    try:
        base = checked_base(a.base)
    except ValueError as e:
        print(f"stream_chat.py: {e}", file=sys.stderr)
        return 2
    if not 1 <= a.max_tokens <= 4096:  # SECURITY: bounded request (CWE-400)
        print("stream_chat.py: --max-tokens must be 1..4096", file=sys.stderr)
        return 2

    try:
        model = a.model
        if not model:
            with OPENER.open(f"{base}/v1/models", timeout=15) as r:
                models = [m["id"] for m in json.load(r).get("data", [])]
            if not models:
                print("stream_chat.py: the runtime lists no models", file=sys.stderr)
                return 1
            model = models[0]
        body = json.dumps({
            "model": model,
            "stream": True,
            "max_tokens": a.max_tokens,
            "messages": [{"role": "user", "content": a.question[:4000]}],
        }).encode()
        req = urllib.request.Request(f"{base}/v1/chat/completions", data=body,
                                     headers={"Content-Type": "application/json"}, method="POST")
        t0 = time.monotonic()
        first = None
        events = 0
        complete = False  # True once "[DONE]" has come and the runtime reported no error
        failed = False
        # SECURITY: the timeout applies to each socket read, so a stalled stream cannot hang forever (CWE-400).
        with OPENER.open(req, timeout=300) as r:
            for raw in r:  # the response is read line by line; SSE events are "data: ..." lines
                line = raw.decode("utf-8", "replace").strip()
                if not line.startswith("data:"):
                    continue
                data = line[5:].strip()
                if data == "[DONE]":
                    complete = not failed
                    break
                chunk = json.loads(data)
                events += 1
                choice = chunk["choices"][0]
                failed = failed or choice.get("finish_reason") == "error"  # the runtime could not go on
                piece = choice.get("delta", {}).get("content")
                if piece:
                    if first is None:
                        first = time.monotonic() - t0
                    sys.stdout.write(safe_text(piece))
                    sys.stdout.flush()
        if not complete:
            print("\nstream_chat.py: the answer broke off before its end", file=sys.stderr)
            return 1
        total = time.monotonic() - t0
        print(f"\n\n[{model}] first text after {first or total:.2f} s, {events} events, {total:.2f} s total", file=sys.stderr)
        return 0
    except urllib.error.HTTPError as e:
        print(f"stream_chat.py: HTTP {e.code}: {safe_text(e.read(300).decode('utf-8', 'replace'))}", file=sys.stderr)
        return 1
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, ConnectionError) as e:
        print(f"stream_chat.py: could not reach the runtime at {base}: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
