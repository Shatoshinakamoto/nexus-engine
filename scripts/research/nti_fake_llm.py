#!/usr/bin/env python3
"""File: scripts/research/nti_fake_llm.py

Purpose: a scripted OpenAI-compatible chat endpoint for the NTI-20/52/63 CLI gate (scripts/research/nti_verification_gate.sh).
It answers POST /v1/chat/completions with the next reply from a JSON list and logs each request body (one JSON line),
so the gate can check what the model was told. Not a model and never a test of model quality (LiveCodeBench is the
method for those); it only drives the `nexus` CLI plumbing.

Inputs: argv PORT REPLIES.json REQUEST_LOG. Trust boundary: binds 127.0.0.1 only; request bodies are written as JSON.
Security: loopback only (CWE-668); bodies capped at 4 MiB (CWE-400); no shell, no eval.
Dependencies: Python standard library only.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

REPLIES = json.load(open(sys.argv[2], encoding="utf-8"))
STATE = {"i": 0}


class Handler(BaseHTTPRequestHandler):
    """Serves GET (model list) and POST (next scripted reply)."""

    def log_message(self, *args):  # quiet
        pass

    def _send(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send({"data": [{"id": "fake-model"}]})

    def do_POST(self):
        n = min(int(self.headers.get("Content-Length", "0")), 4 << 20)  # SECURITY: bounded body (CWE-400)
        req = json.loads(self.rfile.read(n) or b"{}")
        with open(sys.argv[3], "a", encoding="utf-8") as f:
            f.write(json.dumps(req) + "\n")
        reply = REPLIES[min(STATE["i"], len(REPLIES) - 1)]
        STATE["i"] += 1
        self._send({"choices": [{"message": {"role": "assistant", "content": reply}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 20}})


HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()  # SECURITY: loopback only
