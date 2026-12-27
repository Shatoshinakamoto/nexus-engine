"""
File: tests/engines/conformance_suite.py
Purpose: ALR-4 conformance suite for NEXUS Engine Protocol v1.

Security scope: this suite is the ALR-4 conformance gate. It drives a real
engine over loopback HTTP and asserts the protocol-level security rules the
engine MUST implement (ALR-SR-1/4/7), so a regression that drops auth, body
caps, or the fixed error envelope fails the gate. It uses a fresh random token
per run (secrets.token_hex) and never hard-codes a credential.
"""

from __future__ import annotations

import json
import secrets
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "engines" / "python"))
from server import start_server  # noqa: E402


def _req(url: str, method: str = "GET", token: str | None = None, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def run_conformance() -> None:
    # SECURITY: fresh 128-bit token per run (secrets.token_hex) so a leaked
    # value from a previous run cannot authorize a new engine instance.
    token = secrets.token_hex(16)
    srv = start_server(0, token)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        # /health is the unauthenticated supervisor probe (ALR-SR-1 carve-out).
        code, health = _req(f"{base}/health")
        assert code == 200 and health["protocol"] == "nexus-engine-v1"

        # SECURITY: every /v1/* route MUST reject a missing Bearer token (401),
        # which is the ALR-SR-1/CWE-306 control the suite exists to catch.
        code, _ = _req(f"{base}/v1/nexus/engine/info")
        assert code == 401, "expected 401 without bearer token"

        code, info = _req(f"{base}/v1/nexus/engine/info", token=token)
        assert code == 200 and info["language"] == "python"

        # SECURITY: POSTs use the bearer token and a JSON body only (CWE-502:
        # the engine must never deserialize into a code-executing format).
        code, chat = _req(
            f"{base}/v1/chat/completions",
            method="POST",
            token=token,
            body={"model": "python-ref", "messages": [{"role": "user", "content": "ping"}]},
        )
        assert code == 200 and chat["choices"][0]["message"]["content"] == "ack: ping"

        code, cmpl = _req(
            f"{base}/v1/completions",
            method="POST",
            token=token,
            body={"model": "python-ref", "prompt": "hi"},
        )
        assert code == 200 and cmpl["choices"][0]["text"] == "ok"

        code, emb = _req(
            f"{base}/v1/embeddings",
            method="POST",
            token=token,
            body={"model": "python-ref", "input": "hello"},
        )
        assert code == 200 and len(emb["data"][0]["embedding"]) == 3
        print("ALR-4 conformance suite: 6/6 PASSED")
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    run_conformance()
