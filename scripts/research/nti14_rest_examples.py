#!/usr/bin/env python3
# =============================================================================
# File: scripts/research/nti14_rest_examples.py
# Purpose: NTI-14 gate check (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Sends the requests from LM Studio's
#          public REST docs (lmstudio.ai/docs/developer/rest: quickstart, stateful chats, streaming events, list,
#          load, unload, download; read 2026-12-12) to a NEXUS runtime started with NEXUS_LMSTUDIO_API=1, and checks
#          that each answer has LM Studio's documented shape. The only change to each documented request is the
#          model name (the docs use `ibm/granite-4-micro`; we use a model that is in the local models folder).
#          The two documented MCP examples (`integrations`) must be REFUSED: NEXUS does not let a client name MCP
#          servers or plugins (CWE-918), so a 400 there is the expected, passing answer.
# Inputs:  --base (loopback http URL only), --model (local model key), optional --token-env (NAME of an environment
#          variable that holds the runtime's management token; the value is never printed or written).
# Outputs: a JSON report on stdout (or --out FILE, created new with mode 0600): one row per check with pass/fail,
#          status codes and short reasons. Model replies are cut to 200 characters in the report.
# Security controls:
#   - CWE-918: refuses any base URL that is not http://127.0.0.1, http://[::1] or http://localhost.
#   - CWE-532 / NIST AU-9: the token is read from the environment, sent only to the loopback base URL and never
#     logged; the report holds no headers.
#   - Standard library only (urllib, json); run with `python3 -I`.
# Dependencies: none beyond the Python 3 standard library.
# =============================================================================
"""Runs LM Studio's documented REST examples against a NEXUS runtime and reports the result."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DOC_MODEL = "ibm/granite-4-micro"  # the model name the docs use; replaced by --model


def loopback_only(base: str) -> str:
    """Returns the base URL without a trailing slash, or exits when it is not a loopback http URL.

    Security: the token goes only to this machine (CWE-918, CWE-522).
    """
    u = urllib.parse.urlsplit(base)
    if u.scheme != "http" or u.hostname not in ("127.0.0.1", "::1", "localhost") or u.path not in ("", "/"):
        sys.exit("--base must be http://127.0.0.1:PORT, http://[::1]:PORT or http://localhost:PORT")
    return base.rstrip("/")


class Client:
    """Tiny JSON/SSE client for one runtime."""

    def __init__(self, base: str, token: str | None, timeout: float) -> None:
        self.base = base
        self.token = token
        self.timeout = timeout
        # SECURITY: no proxies for loopback traffic (the token must not leave the machine).
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, bytes, str]:
        """Sends one request; returns (status, body bytes, content type). HTTP errors are answers, not raises."""
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if self.token:
            # Same header the docs use: `Authorization: Bearer $LM_API_TOKEN`.
            req.add_header("Authorization", "Bearer " + self.token)
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return r.status, r.read(), r.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers.get("Content-Type", "")


def j(b: bytes) -> dict:
    try:
        v = json.loads(b.decode("utf-8", "replace"))
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def sse(b: bytes) -> list[tuple[str, dict]]:
    """Parses `event:` / `data:` blocks into (name, data) pairs."""
    out = []
    for block in b.decode("utf-8", "replace").split("\n\n"):
        name, data = None, ""
        for line in block.splitlines():
            if line.startswith("event:"):
                name = line[6:].strip()
            elif line.startswith("data:"):
                data += line[5:].strip()
        if name:
            try:
                out.append((name, json.loads(data)))
            except ValueError:
                out.append((name, {}))
    return out


def is_resp_id(v: object) -> bool:
    return isinstance(v, str) and len(v) == 37 and v.startswith("resp_") and all(c in "0123456789abcdef" for c in v[5:])


def message_text(result: dict) -> str:
    for item in reversed(result.get("output") or []):
        if isinstance(item, dict) and item.get("type") == "message":
            return str(item.get("content", ""))
    return ""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--token-env", default=None, help="NAME of the env var holding the management token")
    ap.add_argument("--timeout", type=float, default=600.0)
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    base = loopback_only(a.base)
    token = os.environ.get(a.token_env) if a.token_env else None
    c = Client(base, token, a.timeout)
    m = a.model
    rows: list[dict] = []

    def row(check: str, ok: bool, status: int | None, why: str = "", **extra: object) -> None:
        rows.append({"check": check, "pass": bool(ok), "status": status, "why": why[:300], **extra})

    # --- List your models (GET /api/v1/models)
    s, b, _ = c.call("GET", "/api/v1/models")
    v = j(b)
    models = v.get("models") if isinstance(v.get("models"), list) else []
    entry = next((x for x in models if isinstance(x, dict) and x.get("key") == m), None)
    need = ["type", "publisher", "key", "display_name", "size_bytes", "loaded_instances", "max_context_length", "format"]
    missing = [k for k in need if entry is None or k not in entry]
    row("list: models[] with the documented keys", s == 200 and entry is not None and not missing, s, f"missing={missing}")

    # --- Load a model (POST /api/v1/models/load), documented knobs + echo_load_config
    t = time.time()
    s, b, _ = c.call("POST", "/api/v1/models/load", {"model": m, "context_length": 4096, "flash_attention": True, "echo_load_config": True})
    v = j(b)
    ok = s == 200 and v.get("status") == "loaded" and v.get("instance_id") == m and isinstance(v.get("load_config"), dict)
    row("load: status loaded + instance_id + load_config", ok, s, json.dumps(v)[:200], seconds=round(time.time() - t, 3))

    # --- Quickstart 1: basic chat
    s, b, _ = c.call("POST", "/api/v1/chat", {"model": m, "input": "Write a short haiku about sunrise."})
    v = j(b)
    st = v.get("stats") or {}
    ok = s == 200 and v.get("model_instance_id") == m and message_text(v) != "" and st.get("total_output_tokens", 0) > 0
    row("quickstart chat: output message + stats", ok, s, message_text(v)[:200], stats=st)

    # --- Quickstart 2 and 3: MCP integrations must be refused (CWE-918), with LM Studio's error shape
    for name, integ in [
        ("ephemeral_mcp", {"type": "ephemeral_mcp", "server_label": "huggingface", "server_url": "https://huggingface.co/mcp", "allowed_tools": ["model_search"]}),
        ("plugin", {"type": "plugin", "id": "mcp/playwright", "allowed_tools": ["browser_navigate"]}),
    ]:
        s, b, _ = c.call("POST", "/api/v1/chat", {"model": m, "input": "What is the top trending model on hugging face?", "integrations": [integ], "context_length": 8000})
        e = j(b).get("error") or {}
        row(f"quickstart {name} integration refused (by design)", s == 400 and isinstance(e.get("message"), str), s, str(e.get("message", ""))[:200])

    # --- Stateful chats
    s, b, _ = c.call("POST", "/api/v1/chat", {"model": m, "input": "My favorite color is blue."})
    v1 = j(b)
    rid = v1.get("response_id")
    row("stateful 1: response_id returned", s == 200 and is_resp_id(rid), s, str(rid))
    s, b, _ = c.call("POST", "/api/v1/chat", {"model": m, "input": "What color did I just mention?", "previous_response_id": rid})
    v2 = j(b)
    text = message_text(v2)
    row("stateful 2: new response_id", s == 200 and is_resp_id(v2.get("response_id")) and v2.get("response_id") != rid, s, str(v2.get("response_id")))
    # Model quality, not API shape: recorded, and a miss is reported, not hidden.
    row("stateful 2: reply recalls 'blue' (model quality)", "blue" in text.lower(), s, text[:200])
    s, b, _ = c.call("POST", "/api/v1/chat", {"model": m, "input": "Tell me a joke.", "store": False})
    v3 = j(b)
    row("stateful 3: store false -> no response_id", s == 200 and "response_id" not in v3, s, message_text(v3)[:200])

    # --- Streaming events
    s, b, ctype = c.call("POST", "/api/v1/chat", {"model": m, "input": "Write a short haiku about sunrise.", "stream": True})
    evs = sse(b)
    names = [n for n, _ in evs]
    order_ok = bool(names) and names[0] == "chat.start" and names[-1] == "chat.end"
    for first, second in [("prompt_processing.start", "prompt_processing.end"), ("message.start", "message.end")]:
        order_ok = order_ok and first in names and second in names and names.index(first) < names.index(second)
    types_ok = all(d.get("type") == n for n, d in evs)
    result = evs[-1][1].get("result", {}) if evs else {}
    deltas = "".join(str(d.get("content", "")) for n, d in evs if n == "message.delta")
    row("stream: text/event-stream", s == 200 and ctype.startswith("text/event-stream"), s, ctype)
    row("stream: documented event order", order_ok and "error" not in names, s, " ".join(dict.fromkeys(names)))
    row("stream: data.type equals the event name", types_ok, s)
    row("stream: deltas equal chat.end message, stats filled", deltas == message_text(result) and (result.get("stats") or {}).get("total_output_tokens", 0) > 0, s, deltas[:200], stats=result.get("stats"))

    # --- Download (documented example), download status, unload
    s, b, _ = c.call("POST", "/api/v1/models/download", {"model": m})
    row("download: local model -> already_downloaded", s == 200 and j(b).get("status") == "already_downloaded", s, b.decode("utf-8", "replace")[:200])
    s, b, _ = c.call("POST", "/api/v1/models/download", {"model": DOC_MODEL})
    row("download: remote model -> not_supported (offline-first)", s == 501, s, b.decode("utf-8", "replace")[:200])
    s, b, _ = c.call("GET", "/api/v1/models/download/status/job_493c7c9ded")
    row("download status: no jobs -> 404", s == 404, s)
    s, b, _ = c.call("POST", "/api/v1/models/unload", {"instance_id": m})
    row("unload: instance_id echoed", s == 200 and j(b).get("instance_id") == m, s)

    shape = [r for r in rows if "model quality" not in r["check"]]
    report = {
        "harness": "scripts/research/nti14_rest_examples.py",
        "model": m,
        "docs_read": "2026-12-12",
        "shape_checks_passed": sum(r["pass"] for r in shape),
        "shape_checks_total": len(shape),
        "rows": rows,
    }
    text_out = json.dumps(report, indent=2)
    if a.out:
        # SECURITY: create new, owner-only (no clobbering an existing file, CWE-377).
        fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text_out + "\n")
    print(text_out)
    return 0 if report["shape_checks_passed"] == report["shape_checks_total"] else 1


if __name__ == "__main__":
    sys.exit(main())
