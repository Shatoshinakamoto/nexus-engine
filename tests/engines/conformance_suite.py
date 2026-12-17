"""
File: tests/engines/conformance_suite.py
Purpose: ALR-4 conformance suite for NEXUS Engine Protocol v1.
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
    token = secrets.token_hex(16)
    srv = start_server(0, token)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        code, health = _req(f"{base}/health")
        assert code == 200 and health["protocol"] == "nexus-engine-v1"

        code, _ = _req(f"{base}/v1/nexus/engine/info")
        assert code == 401, "expected 401 without bearer token"

        code, info = _req(f"{base}/v1/nexus/engine/info", token=token)
        assert code == 200 and info["language"] == "python"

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
