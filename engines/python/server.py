"""
File: engines/python/server.py
Purpose: ALR-5 Python reference engine implementing NEXUS Engine Protocol v1.
Inputs:  Loopback HTTP requests with Bearer token auth.
Outputs: OpenAI-compatible JSON responses and /v1/nexus/engine/info.
Security controls:
  - ALR-SR-1 (CWE-306): binds strictly to 127.0.0.1 and checks Bearer token via hmac.compare_digest.
  - ALR-SR-4 (CWE-502): no pickle deserialization; JSON-only request/response handling.
  - ALR-SR-7 (CWE-400): 1 MiB max request body cap.
"""

from __future__ import annotations

import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 1024 * 1024


class NexusPythonEngineHandler(BaseHTTPRequestHandler):
    token: str = ""

    def log_message(self, format: str, *args) -> None:
        return

    def _send_json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        expected = f"Bearer {self.token}".encode("utf-8")
        got = self.headers.get("Authorization", "").encode("utf-8")
        return bool(self.token) and hmac.compare_digest(got, expected)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"status": "ok", "protocol": "nexus-engine-v1"})
            return
        if not self._authorized():
            self._send_json(401, {"error": {"code": "unauthorized", "message": "invalid token"}})
            return
        if self.path == "/v1/nexus/engine/info":
            self._send_json(
                200,
                {
                    "name": "nexus-python-ref",
                    "language": "python",
                    "version": "1.0.0",
                    "devices": ["cpu"],
                    "model_formats": ["safetensors", "gguf"],
                    "capabilities": {
                        "streaming": False,
                        "mid_prompt_injection": False,
                        "images": False,
                        "audio": False,
                    },
                },
            )
            return
        self._send_json(404, {"error": {"code": "not_found", "message": "unknown route"}})

    def do_POST(self) -> None:
        if not self._authorized():
            self._send_json(401, {"error": {"code": "unauthorized", "message": "invalid token"}})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": {"code": "bad_request", "message": "invalid length"}})
            return
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(413, {"error": {"code": "payload_too_large", "message": "body out of bounds"}})
            return
        try:
            req = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": {"code": "bad_json", "message": "invalid json"}})
            return

        if self.path == "/v1/chat/completions":
            msgs = req.get("messages", [])
            last = msgs[-1].get("content", "") if msgs else ""
            self._send_json(
                200,
                {
                    "id": "chatcmpl-pyref",
                    "object": "chat.completion",
                    "model": req.get("model", "python-ref"),
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": f"ack: {last}"},
                            "finish_reason": "stop",
                        }
                    ],
                },
            )
            return
        if self.path == "/v1/completions":
            self._send_json(
                200,
                {
                    "id": "cmpl-pyref",
                    "object": "text_completion",
                    "model": req.get("model", "python-ref"),
                    "choices": [{"index": 0, "text": "ok", "finish_reason": "stop"}],
                },
            )
            return
        if self.path == "/v1/embeddings":
            self._send_json(
                200,
                {
                    "object": "list",
                    "model": req.get("model", "python-ref"),
                    "data": [{"object": "embedding", "index": 0, "embedding": [0.0, 1.0, 0.0]}],
                },
            )
            return
        self._send_json(404, {"error": {"code": "not_found", "message": "unknown route"}})


def start_server(port: int, token: str) -> ThreadingHTTPServer:
    class Handler(NexusPythonEngineHandler):
        pass

    Handler.token = token
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    srv = start_server(int(os.environ.get("NEXUS_ENGINE_PORT", "18080")), os.environ["NEXUS_ENGINE_TOKEN"])
    srv.serve_forever()
