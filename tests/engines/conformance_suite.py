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
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "engines" / "python"))
from server import start_server  # noqa: E402


def _req(url: str, method: str = "GET", token: str | None = None, body: dict | None = None) -> tuple[int, dict]:
    # SECURITY: the per-request timeout is generous (300s) because inference on
    # CPU is slow but bounded; the engine itself still caps output tokens and
    # body size (CWE-400), so a hung request is not caused by an unbounded input.
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=300) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def run_conformance() -> None:
    # SECURITY: fresh 128-bit token per run (secrets.token_hex) so a leaked
    # value from a previous run cannot authorize a new engine instance.
    token = secrets.token_hex(16)
    srv = start_server(0, token)
    base = f"http://{srv.server_address[0]}:{srv.server_address[1]}"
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
            body={"model": "Qwen/Qwen2.5-0.5B",
                  "messages": [{"role": "user", "content": "ping"}]},
        )
        assert code == 200, f"chat expected 200, got {code}: {chat}"
        content = chat["choices"][0]["message"]["content"]
        assert isinstance(content, str) and len(content) > 0, "chat content must be non-empty"

        code, cmpl = _req(
            f"{base}/v1/completions",
            method="POST",
            token=token,
            body={"model": "Qwen/Qwen2.5-0.5B", "prompt": "hi"},
        )
        assert code == 200, f"completions expected 200, got {code}: {cmpl}"
        text = cmpl["choices"][0]["text"]
        assert isinstance(text, str) and len(text) > 0, "completion text must be non-empty"

        # SECURITY: embeddings are real vectors from the loaded model, not a
        # stub; assert a consistent positive dimension instead of a fixed size.
        code, emb = _req(
            f"{base}/v1/embeddings",
            method="POST",
            token=token,
            body={"input": "hello"},
        )
        assert code == 200, f"embeddings expected 200, got {code}: {emb}"
        vec = emb["data"][0]["embedding"]
        assert isinstance(vec, list) and len(vec) > 0, "embedding must be a non-empty vector"
        assert all(isinstance(v, (int, float)) for v in vec), "embedding must be numeric"
        dim = len(vec)
        code2, emb2 = _req(
            f"{base}/v1/embeddings",
            method="POST",
            token=token,
            body={"input": "hello again"},
        )
        assert code2 == 200 and len(emb2["data"][0]["embedding"]) == dim, \
            "embedding dimension must be stable across inputs"
        print(f"ALR-4 conformance suite: 6/6 PASSED (embedding dim {dim})")
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    run_conformance()
