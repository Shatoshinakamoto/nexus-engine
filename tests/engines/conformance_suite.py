"""
File: tests/engines/conformance_suite.py
Purpose: ALR-4 conformance suite for NEXUS Engine Protocol v1.
Supports both:
  - Zero-arg self-test mode launching `engines/python/server.py` on loopback.
  - External target mode via `--url http://127.0.0.1:<port> --token <bearer>`
    (with optional `--model`, `--max-body-bytes`, `--stream`, `--expect-language`).
Security controls:
  - ALR-SR-1: refuses non-loopback `--url` targets unless `--allow-non-loopback`
    is explicitly passed so bearer tokens are never sent off-host accidentally.
  - ALR-SR-7: checks bounded request payload rejection (413) and fixed JSON error
    envelopes on 400/401/404/413 without leaking stack traces.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "engines" / "python"))
from server import MAX_BODY_BYTES, start_server  # noqa: E402

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _raw_req(
    url: str,
    method: str = "GET",
    token: str | None = None,
    raw_body: bytes | None = None,
    content_type: str = "application/json",
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    headers: dict[str, str] = {}
    if raw_body is not None:
        headers["Content-Type"] = content_type
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=raw_body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def _req(
    url: str,
    method: str = "GET",
    token: str | None = None,
    body: dict | None = None,
) -> tuple[int, dict]:
    raw = json.dumps(body).encode("utf-8") if body is not None else None
    code, _, data = _raw_req(url, method=method, token=token, raw_body=raw)
    return code, json.loads(data.decode("utf-8"))


def _assert_error_envelope(payload: dict, label: str) -> None:
    err = payload.get("error")
    assert isinstance(err, dict), f"{label}: missing error object: {payload}"
    assert isinstance(err.get("code"), str) and err["code"], f"{label}: missing error.code"
    assert isinstance(err.get("message"), str) and err["message"], f"{label}: missing error.message"
    joined = json.dumps(payload).lower()
    assert "traceback" not in joined, f"{label}: leaked traceback in error envelope"


def _assert_loopback(base_url: str, allow_non_loopback: bool) -> None:
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"unsupported URL scheme: {parsed.scheme}")
    host = (parsed.hostname or "").lower()
    if not allow_non_loopback and host not in LOOPBACK_HOSTS:
        raise ValueError(
            f"refusing non-loopback target '{host}' (pass --allow-non-loopback to override)"
        )


def _check_sse_stream(base: str, token: str, model: str) -> None:
    raw = json.dumps(
        {
            "model": model,
            "stream": True,
            "messages": [{"role": "user", "content": "stream-ping"}],
        }
    ).encode("utf-8")
    code, headers, data = _raw_req(
        f"{base}/v1/chat/completions",
        method="POST",
        token=token,
        raw_body=raw,
        timeout=15.0,
    )
    assert code == 200, f"SSE stream expected 200, got {code}"
    ctype = headers.get("content-type", "")
    assert "text/event-stream" in ctype, f"expected text/event-stream, got {ctype!r}"
    lines = [ln.strip() for ln in data.decode("utf-8").splitlines() if ln.strip()]
    data_lines = [ln for ln in lines if ln.startswith("data:")]
    assert data_lines, "SSE stream returned no data: frames"
    assert data_lines[-1] == "data: [DONE]", "SSE stream missing terminal [DONE] frame"


def run_against_url(
    base_url: str,
    token: str,
    *,
    model: str = "python-ref",
    max_body_bytes: int = MAX_BODY_BYTES,
    expect_language: str | None = None,
    strict_self_test: bool = False,
    check_stream: bool = False,
    allow_non_loopback: bool = False,
) -> int:
    """Runs NEXUS Engine Protocol v1 conformance checks against `base_url`."""
    _assert_loopback(base_url, allow_non_loopback)
    base = base_url.rstrip("/")
    checks = 0

    code, health = _req(f"{base}/health")
    assert code == 200, f"/health expected 200, got {code}"
    if strict_self_test:
        assert health.get("protocol") == "nexus-engine-v1"
    else:
        assert health.get("protocol") == "nexus-engine-v1" or health.get("ok") is True, (
            f"/health missing protocol or ok=true: {health}"
        )
    checks += 1

    code, unauth = _req(f"{base}/v1/nexus/engine/info")
    assert code == 401, f"expected 401 without bearer token, got {code}"
    _assert_error_envelope(unauth, "401-unauthorized")
    checks += 1

    code, info = _req(f"{base}/v1/nexus/engine/info", token=token)
    assert code == 200, f"engine info expected 200, got {code}"
    for key in ("name", "language", "version", "devices", "model_formats", "capabilities"):
        assert key in info, f"engine info missing required key {key!r}"
    if expect_language is not None:
        assert info["language"] == expect_language, (
            f"expected language {expect_language!r}, got {info['language']!r}"
        )
    checks += 1

    code, chat = _req(
        f"{base}/v1/chat/completions",
        method="POST",
        token=token,
        body={"model": model, "messages": [{"role": "user", "content": "ping"}]},
    )
    assert code == 200, f"chat completions expected 200, got {code}"
    content = chat["choices"][0]["message"]["content"]
    assert isinstance(content, str) and content, "chat completion content missing"
    if strict_self_test:
        assert content == "ack: ping"
    checks += 1

    code, cmpl = _req(
        f"{base}/v1/completions",
        method="POST",
        token=token,
        body={"model": model, "prompt": "hi"},
    )
    assert code == 200, f"completions expected 200, got {code}"
    text = cmpl["choices"][0]["text"]
    assert isinstance(text, str) and text, "completion text missing"
    if strict_self_test:
        assert text == "ok"
    checks += 1

    code, emb = _req(
        f"{base}/v1/embeddings",
        method="POST",
        token=token,
        body={"model": model, "input": "hello"},
    )
    assert code == 200, f"embeddings expected 200, got {code}"
    vec = emb["data"][0]["embedding"]
    assert isinstance(vec, list) and len(vec) >= 1, "embedding vector empty"
    if strict_self_test:
        assert len(vec) == 3
    checks += 1

    code, not_found = _req(f"{base}/v1/nexus/does-not-exist", token=token)
    assert code == 404, f"expected 404 for unknown route, got {code}"
    _assert_error_envelope(not_found, "404-not-found")
    checks += 1

    code, _, bad_raw = _raw_req(
        f"{base}/v1/chat/completions",
        method="POST",
        token=token,
        raw_body=b"{not-valid-json",
    )
    assert code == 400, f"expected 400 for malformed JSON, got {code}"
    _assert_error_envelope(json.loads(bad_raw.decode("utf-8")), "400-bad-json")
    checks += 1

    oversized = b"{" + (b" " * (max_body_bytes + 64)) + b"}"
    code, _, big_raw = _raw_req(
        f"{base}/v1/chat/completions",
        method="POST",
        token=token,
        raw_body=oversized,
    )
    assert code == 413, f"expected 413 for oversized body, got {code}"
    _assert_error_envelope(json.loads(big_raw.decode("utf-8")), "413-payload-too-large")
    checks += 1

    if check_stream:
        _check_sse_stream(base, token, model)
        checks += 1

    print(f"ALR-4 conformance suite: {checks}/{checks} PASSED")
    return checks


def run_conformance() -> None:
    token = secrets.token_hex(16)
    srv = start_server(0, token)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        run_against_url(
            base,
            token,
            model="python-ref",
            max_body_bytes=MAX_BODY_BYTES,
            expect_language="python",
            strict_self_test=True,
            check_stream=False,
        )
    finally:
        srv.shutdown()
        srv.server_close()


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="ALR-4 conformance suite for NEXUS Engine Protocol v1."
    )
    parser.add_argument(
        "--url",
        help="Target engine base URL (loopback only unless --allow-non-loopback).",
    )
    parser.add_argument(
        "--token",
        help="Bearer token for --url mode (required when --url is set).",
    )
    parser.add_argument("--model", default="python-ref", help="Model id for request probes.")
    parser.add_argument(
        "--max-body-bytes",
        type=int,
        default=MAX_BODY_BYTES,
        help="Configured body limit used for the 413 payload-limit check.",
    )
    parser.add_argument("--expect-language", help="Assert engine/info language field matches.")
    parser.add_argument(
        "--stream",
        action="store_true",
        help="Also verify SSE streaming (text/event-stream ending in data: [DONE]).",
    )
    parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Override loopback-only safety check (use with caution).",
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = _parse_args()
    if args.url:
        if not args.token:
            raise SystemExit("error: --token is required when --url is specified")
        run_against_url(
            args.url,
            args.token,
            model=args.model,
            max_body_bytes=args.max_body_bytes,
            expect_language=args.expect_language,
            strict_self_test=False,
            check_stream=args.stream,
            allow_non_loopback=args.allow_non_loopback,
        )
    else:
        run_conformance()
