#!/usr/bin/env python3
"""NTI-62 study: an external coding CLI as a coordinator worker, measured LiveCodeBench-style.

Purpose
    Row NTI-62 of docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md asks for a written design (docs/research/
    nti62-cli-workers.md) plus one measured run of an external coding CLI working as a NEXUS coordinator worker.
    This script is that run. The coordinator gives each worker one task folder (TASK.md + empty solution.py),
    starts the worker from an agent spec (a command line with {task} and {dir} placeholders, the shape
    fast-anything's `--agent` uses), waits with a time limit, and then grades solution.py itself on ALL of the
    problem's tests (the worker never sees the hidden ones). A counting relay between the worker and the model
    endpoint records every request's token usage, so any CLI can be measured the same way.

Inputs / outputs and trust boundaries
    * problems JSONL from `nexus_lcb.py select` (trusted local file).
    * the worker CLI is third-party code: it runs in a fresh scratch folder with a minimal environment (no real
      keys, HOME inside the scratch folder), a wall-clock limit, and only the loopback relay as its model endpoint.
    * solution.py is UNTRUSTED model output: graded only by nexus_lcb's sandboxed child (`unshare -rn`, rlimits,
      empty environment; CWE-94).
    * output: results JSONL (per problem: solved, tokens, seconds, exit code) and a summary JSON.

Security
    SECURITY: the relay listens on 127.0.0.1 only and forwards only POST /v1/chat/completions to the configured
    endpoint (no open proxy, CWE-441); bodies are size-capped (CWE-400); the worker gets a placeholder API key,
    never a real one (CWE-798); the worker's argv is a list (no shell, CWE-78); worker output logs are capped.

Dependencies: Python standard library, scripts/lcb/nexus_lcb.py, and the worker CLI under test (e.g. aider-chat).
"""
from __future__ import annotations

import argparse
import http.server
import json
import os
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "lcb"))
import nexus_lcb  # noqa: E402

MAX_BODY = 8 * 1024 * 1024      # SECURITY: request/response cap through the relay (CWE-400)
MAX_LOG = 20_000                 # characters of worker output kept per task
PLACEHOLDER_KEY = "not-a-real-key-local-relay"  # SECURITY: workers never see a real credential (CWE-798)


class Usage:
    """Thread-safe token counter shared by the relay and the coordinator."""

    def __init__(self):
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        self.prompt = self.completion = self.requests = self.unmetered = 0

    def add(self, usage: dict | None):
        with self.lock:
            self.requests += 1
            if not usage:
                self.unmetered += 1
                return
            self.prompt += int(usage.get("prompt_tokens") or 0)
            self.completion += int(usage.get("completion_tokens") or 0)


def make_relay(upstream: str, usage: Usage):
    """Builds a loopback HTTP handler that forwards chat completions and counts usage."""

    class Relay(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):  # quiet; nothing from requests is logged (CWE-532)
            pass

        def do_GET(self):
            # Some CLIs list models first; answer with the one configured model, never forward GETs.
            if self.path.rstrip("/").endswith("/models"):
                body = json.dumps({"object": "list", "data": [{"id": self.server.model_id, "object": "model"}]}).encode()
                self._send(200, body)
            else:
                self._send(404, b'{"error":"not found"}')

        def do_POST(self):
            # SECURITY: only the chat route is relayed; any other path is refused (no open proxy, CWE-441).
            if not self.path.rstrip("/").endswith("/chat/completions"):
                self._send(404, b'{"error":"not found"}')
                return
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > MAX_BODY:
                self._send(413, b'{"error":"body too large"}')
                return
            req = json.loads(self.rfile.read(n))
            streamed = bool(req.get("stream"))
            req["stream"] = False  # the relay meters whole responses; it answers in the shape the client asked for
            up = urllib.request.Request(upstream.rstrip("/") + "/v1/chat/completions", data=json.dumps(req).encode(),
                                        headers={"Content-Type": "application/json"}, method="POST")
            try:
                with urllib.request.urlopen(up, timeout=1800) as r:
                    resp = json.loads(r.read(MAX_BODY))
            except Exception as e:  # noqa: BLE001 - report upstream failure to the worker as a 502
                usage.add(None)
                self._send(502, json.dumps({"error": type(e).__name__}).encode())
                return
            usage.add(resp.get("usage"))
            if not streamed:
                self._send(200, json.dumps(resp).encode())
                return
            # Re-emit the whole answer as one SSE chunk for clients that insisted on streaming.
            msg = resp["choices"][0]["message"]
            chunk = {"id": resp.get("id"), "object": "chat.completion.chunk", "model": resp.get("model"),
                     "choices": [{"index": 0, "delta": {"role": "assistant", "content": msg.get("content") or ""},
                                  "finish_reason": resp["choices"][0].get("finish_reason")}], "usage": resp.get("usage")}
            data = ("data: " + json.dumps(chunk) + "\n\ndata: [DONE]\n\n").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _send(self, code: int, body: bytes):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Relay


def task_text(p: dict) -> str:
    """The worker's task: the LiveCodeBench prompt, told to write the answer into solution.py."""
    return (nexus_lcb.build_prompt(p) + "\nWrite the complete solution into the file solution.py (replace its contents). "
            "Do not create other files.\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--problems", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--endpoint", default="http://127.0.0.1:11500", help="model endpoint (base URL, no /v1)")
    ap.add_argument("--model", required=True, help="model id the relay advertises")
    ap.add_argument("--agent", required=True,
                    help="agent spec: command line with {task} (task file), {dir} (task folder), {base} (relay URL "
                         "ending in /v1), {model}; split with shlex, run without a shell")
    ap.add_argument("--count", type=int, default=10)
    ap.add_argument("--worker-timeout", type=int, default=900)
    ap.add_argument("--timeout", type=int, default=6, help="per-test grading limit, seconds")
    a = ap.parse_args(argv)

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    probs = [json.loads(l) for l in open(a.problems, encoding="utf-8")][: a.count]
    usage = Usage()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_relay(a.endpoint, usage))  # SECURITY: loopback only
    srv.model_id = a.model
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}/v1"
    prefix = nexus_lcb.sandbox_prefix()
    rows = []
    path = out / "results.jsonl"
    with open(path, "w", encoding="utf-8") as f:
        for p in probs:
            usage.reset()
            with tempfile.TemporaryDirectory(prefix="nti62-") as td:
                d = Path(td)
                (d / "work").mkdir()
                (d / "home").mkdir()
                task = d / "work" / "TASK.md"
                task.write_text(task_text(p), encoding="utf-8")
                (d / "work" / "solution.py").write_text("", encoding="utf-8")
                argv_ = [x.format(task=str(task), dir=str(d / "work"), base=base, model=a.model) for x in shlex.split(a.agent)]
                # SECURITY: minimal environment; placeholder key; HOME in scratch so the CLI cannot read the
                # operator's config or credentials; telemetry switches off (NTI-59).
                env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(d / "home"), "LANG": "C.UTF-8",
                       "OPENAI_API_KEY": PLACEHOLDER_KEY, "OPENAI_API_BASE": base, "DO_NOT_TRACK": "1",
                       "AIDER_ANALYTICS": "false", "AIDER_CHECK_UPDATE": "false"}
                for k in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"):
                    if k in os.environ:  # keep the sandbox's outbound proxy settings, if any
                        env[k] = os.environ[k]
                env["NO_PROXY"] = "127.0.0.1,localhost"
                t0 = time.time()
                try:
                    cp = subprocess.run(argv_, cwd=d / "work", env=env, capture_output=True, text=True,
                                        timeout=a.worker_timeout, stdin=subprocess.DEVNULL)
                    rc, log = cp.returncode, (cp.stdout + cp.stderr)[-MAX_LOG:]
                except subprocess.TimeoutExpired:
                    rc, log = "timeout", ""
                secs = round(time.time() - t0, 1)
                code = (d / "work" / "solution.py").read_text(encoding="utf-8", errors="replace")[:200_000]
                extra = sorted(x.name for x in (d / "work").iterdir() if x.name not in ("TASK.md", "solution.py"))
            if code.strip():
                res = grade(code, p, a.timeout, prefix)
            else:
                res = {"passed": False, "error": "empty solution.py"}
            row = {"question_id": p["question_id"], "solved": bool(res.get("passed")), "error": res.get("error"),
                   "prompt_tokens": usage.prompt, "completion_tokens": usage.completion,
                   "tokens": usage.prompt + usage.completion, "requests": usage.requests, "unmetered": usage.unmetered,
                   "seconds": secs, "exit": rc, "extra_files": extra, "log_tail": log[-2000:]}
            f.write(json.dumps(row) + "\n")
            f.flush()
            rows.append(row)
            print(f"{p['question_id']} solved={row['solved']} tokens={row['tokens']} req={row['requests']} t={secs} rc={rc}", file=sys.stderr)
    srv.shutdown()
    s = sum(r["solved"] for r in rows)
    tok = sum(r["tokens"] for r in rows)
    summary = {"agent": a.agent, "problems": len(rows), "solved": s, "tokens": tok,
               "tokens_per_solved": round(tok / s, 1) if s else None, "requests": sum(r["requests"] for r in rows),
               "unmetered": sum(r["unmetered"] for r in rows), "seconds": round(sum(r["seconds"] for r in rows), 1)}
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))
    return 0


def grade(code: str, p: dict, timeout: int, prefix: list) -> dict:
    """Grades worker code on all tests in nexus_lcb's sandboxed child. Never raises."""
    job = {"code": code, "tests": p["tests"], "fn_name": p.get("fn_name"), "timeout_s": timeout}
    with tempfile.TemporaryDirectory(prefix="nti62-grade-") as td:
        try:
            cp = subprocess.run(prefix + [sys.executable, "-I", str(nexus_lcb.CHILD)], input=json.dumps(job),
                                capture_output=True, text=True, cwd=td, env={"PATH": "/usr/bin:/bin"},
                                timeout=timeout * (len(p["tests"]) + 2) + 30)
            return json.loads(cp.stdout.strip().splitlines()[-1])
        except (subprocess.TimeoutExpired, IndexError, ValueError) as e:
            return {"passed": False, "error": f"grader: {type(e).__name__}"}


if __name__ == "__main__":
    sys.exit(main())
