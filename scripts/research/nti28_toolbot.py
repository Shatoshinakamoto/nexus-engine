#!/usr/bin/env python3
"""NTI-28 scripted upstream ("toolbot") for the client matrix's protocol cells (research harness, not product code).

Purpose: separate WIRE compatibility from MODEL quality. A small local model often answers a coding client with
text instead of a tool call, so a failed "write hello.py" cell does not say whether the client <-> NEXUS router path
can carry tool calls at all. This upstream speaks OpenAI Chat Completions (streaming and not) and, when the request
offers a file-writing or shell tool, answers with exactly one well-formed call to it; after a tool result it answers
"done". It is clearly a scripted test double: matrix cells that use it are labelled "protocol", never "model".

Inputs: OpenAI chat requests on 127.0.0.1:<port>/v1/chat/completions (from nexus-router9).
Outputs: one tool call or the text "done".
Security: binds to loopback only; request bodies are capped at 8 MiB; the working folder it writes into the tool
arguments is taken from the client's own system prompt and only used as text (this process writes no files).
Dependencies: Python standard library only.
"""
import argparse
import http.server
import json
import re
import time

CONTENT = "print('hello from nexus')\n"
CWD = re.compile(r"(?:Primary working directory|Working directory|current working directory|working in the directory|cwd)[^/\n]*?(/[^\s'\"`<>\\]+)", re.I)


def plan(req):
    """Returns ("tool", name, args) or ("text", "done")."""
    msgs = req.get("messages") or []
    if any(m.get("role") == "tool" for m in msgs):
        return ("text", "done")
    tools = {(t.get("function") or {}).get("name", ""): t for t in req.get("tools") or []}
    system = "\n".join(m.get("content") if isinstance(m.get("content"), str) else json.dumps(m.get("content")) for m in msgs if m.get("role") == "system")
    # Search raw message text (not JSON-escaped text, where a newline is the two characters backslash-n).
    texts = [m.get("content") if isinstance(m.get("content"), str) else json.dumps(m.get("content")) for m in msgs]
    m = CWD.search(system) or next((x for x in (CWD.search(t or "") for t in texts) if x), None)
    cwd = m.group(1).rstrip(".,;:") if m else "."
    path = f"{cwd}/hello.py" if cwd != "." else "hello.py"
    for name, args in (
        ("Write", {"file_path": path, "content": CONTENT}),               # Claude Code
        ("write_file", {"file_path": path, "content": CONTENT}),          # Qwen Code / Gemini CLI style
        ("exec_command", {"cmd": "printf \"print('hello from nexus')\\n\" > hello.py"}),  # Codex
        ("shell", {"command": ["bash", "-lc", "printf \"print('hello from nexus')\\n\" > hello.py"]}),
    ):
        if name in tools:
            return ("tool", name, args)
    return ("text", "done")


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = json.dumps({"object": "list", "data": [{"id": "script", "object": "model"}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("content-length", "0"))
        if n > 8 * 1024 * 1024:
            self.send_response(413)
            self.end_headers()
            return
        req = json.loads(self.rfile.read(n) or b"{}")
        p = plan(req)
        if ARGS.dump:
            with open(ARGS.dump, "a") as f:
                f.write(json.dumps(req) + "\n")
        with open(ARGS.log, "a") as f:
            hits = sorted(set(re.findall(r".{40}/tmp/nti28-[A-Za-z0-9_]+", json.dumps(req.get("messages") or []))))[:3]
            f.write(json.dumps({"t": time.time(), "cwd_context": hits, "tools": [((t.get("function") or {}).get("name")) for t in req.get("tools") or []][:40], "answer": p[:2]}) + "\n")
        cid = "call_toolbot1"
        if not req.get("stream"):
            msg = {"role": "assistant", "content": p[1] if p[0] == "text" else ""}
            if p[0] == "tool":
                msg["tool_calls"] = [{"id": cid, "type": "function", "function": {"name": p[1], "arguments": json.dumps(p[2])}}]
            body = json.dumps({"id": "x", "object": "chat.completion", "model": "script", "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if p[0] == "tool" else "stop"}],
                               "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()

        def chunk(delta, finish=None):
            c = {"id": "x", "object": "chat.completion.chunk", "model": "script", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
            self.wfile.write(f"data: {json.dumps(c)}\n\n".encode())

        if p[0] == "tool":
            chunk({"role": "assistant", "tool_calls": [{"index": 0, "id": cid, "type": "function", "function": {"name": p[1], "arguments": ""}}]})
            chunk({"tool_calls": [{"index": 0, "function": {"arguments": json.dumps(p[2])}}]})
            chunk({}, "tool_calls")
        else:
            chunk({"role": "assistant", "content": p[1]})
            chunk({}, "stop")
        self.wfile.write(b"data: [DONE]\n\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Scripted upstream for the client compatibility matrix")
    ap.add_argument("--port", type=int, default=18998)
    ap.add_argument("--log", default="/tmp/nti28/toolbot.jsonl")
    ap.add_argument("--dump", default="", help="debug: append each request body to this file")
    ARGS = ap.parse_args()
    http.server.ThreadingHTTPServer(("127.0.0.1", ARGS.port), H).serve_forever()
