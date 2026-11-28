#!/usr/bin/env python3
"""
@file fixture.py
@description Process fixture for the W4 real-run suite: compiles a real pinned model with
             `nexus-ollama`, starts a real `nexus-runtime serve` and a real `nexus-proxy` in
             front of it, and offers small HTTP helpers. No mock mode, no canned responses.
@security  SECURITY: binds loopback only (CWE-668, NIST SC-7); every child process gets a
          timeout and is killed on teardown (CWE-400); scratch files live in a fresh
          temp directory (CWE-377); no secret is written anywhere (CWE-798).
@standards NIST SP 800-218 PW.8 (test), OWASP ASVS V14, CWE-20.
@deps     Python standard library only (nothing to pin or CVE-check).

Models come from `scripts/real/fetch_models.py` (pinned revisions, SHA-256 checked). When a
model is missing the dependent tests skip with a clear reason; they never fall back to a mock.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO = Path(__file__).resolve().parents[3]
BIN = Path(os.environ.get("NEXUS_BIN_DIR", REPO / "target" / "release"))
MODELS = Path(os.environ.get("NEXUS_REAL_MODELS", Path.home() / ".cache" / "nexus-real-models"))


def free_port() -> int:
    """Ask the kernel for an unused loopback port (SECURITY: loopback only)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http(method: str, url: str, body: Any = None, headers: Optional[Dict[str, str]] = None,
         timeout: float = 180.0, raw: Optional[bytes] = None) -> Tuple[int, Dict[str, str], bytes]:
    """One HTTP request; returns (status, lower-cased headers, body). HTTP errors are returned, not raised."""
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    hdrs = dict(headers or {})
    if data is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


def jget(url: str, **kw: Any) -> Tuple[int, Any]:
    status, _, body = http("GET", url, **kw)
    try:
        return status, json.loads(body)
    except ValueError:
        return status, body.decode("utf-8", "replace")


def jpost(url: str, body: Any, **kw: Any) -> Tuple[int, Any]:
    status, _, raw = http("POST", url, body, **kw)
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw.decode("utf-8", "replace")


def wait_health(url: str, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if http("GET", url + "/health", timeout=2)[0] == 200:
                return
        except OSError:
            pass
        time.sleep(0.2)
    raise RuntimeError(f"{url} did not become healthy")


class Stack:
    """Real runtime + real proxy on free loopback ports, with a throwaway state database."""

    def __init__(self, models: List[Tuple[str, str, str]], proxy_args: Optional[List[str]] = None,
                 env: Optional[Dict[str, str]] = None, with_runtime: bool = True,
                 mcp_servers: Optional[Dict[str, Dict[str, Any]]] = None,
                 tool_policies: Optional[Dict[str, str]] = None,
                 allow_write: Optional[List[str]] = None,
                 gateway_env: Optional[Dict[str, str]] = None) -> None:
        """models: (source relative to MODELS, output name, quant policy).

        mcp_servers: {name: {"command": ..., "args": [...]}} real MCP servers the gateway starts (stdio).
        tool_policies: {"server:tool": "readonly|write|destructive"}; only these tools are allowed.
        allow_write: tools the *proxy* operator grants for write calls (NEXUS_ALLOW_WRITE_TOOLS).
        SECURITY: the gateway token is random per run, passed by environment (never argv, CWE-214).
        """
        self.tmp = Path(tempfile.mkdtemp(prefix="nexus-w4-"))
        self.models_dir = self.tmp / "models"
        self.models_dir.mkdir()
        self.logs = self.tmp / "logs"
        self.logs.mkdir()
        self.procs: List[subprocess.Popen] = []
        self.runtime_port = free_port()
        self.proxy_port = free_port()
        self.env = {**os.environ, **(env or {})}
        for src, name, policy in models:
            source = MODELS / src
            if not source.exists():
                raise FileNotFoundError(f"model {src} missing; run scripts/real/fetch_models.py")
            subprocess.run([str(BIN / "nexus-ollama"), "compile", str(source), "-o",
                            str(self.models_dir / f"{name}.nexus"), "--policy", policy],
                           check=True, capture_output=True, timeout=600)
        if with_runtime:
            self._spawn("runtime", [str(BIN / "nexus-runtime"), "serve", "--models-dir", str(self.models_dir),
                                    "--port", str(self.runtime_port)])
            wait_health(self.runtime_url)
        self.gateway_port = None
        self.gateway_token = None
        if mcp_servers:
            self.gateway_port = free_port()
            self.gateway_token = secrets.token_hex(24)
            servers = [{"name": n, "options": {"type": "stdio", "command": c["command"], "args": c["args"], "env": c.get("env", {})}}
                       for n, c in mcp_servers.items()]
            genv = {**self.env, "NEXUS_MCP_GATEWAY_TOKEN": self.gateway_token,
                    "NEXUS_MCP_GATEWAY_PORT": str(self.gateway_port),
                    "NEXUS_MCP_SERVERS": json.dumps(servers),
                    "NEXUS_MCP_ALLOWED_TOOLS": ",".join(tool_policies or {}),
                    "NEXUS_MCP_TOOL_POLICIES": json.dumps(tool_policies or {}), **(gateway_env or {})}
            self._spawn("gateway", ["node", str(REPO / "packages" / "mcp-gateway" / "dist" / "host" / "service.js")], genv)
            wait_health(self.gateway_url)
            self.env.update({"NEXUS_MCP_GATEWAY_TOKEN": self.gateway_token,
                             "NEXUS_MCP_GATEWAY_URL": self.gateway_url,
                             "NEXUS_MCP_TOOL_POLICIES": json.dumps(tool_policies or {}),
                             "NEXUS_ALLOW_WRITE_TOOLS": ",".join(allow_write or [])})
        args = [str(BIN / "nexus-proxy"), "--port", str(self.proxy_port), "--db-path", str(self.tmp / "state.db"),
                *(([] if proxy_args and "--ollama-url" in proxy_args else ["--ollama-url", self.runtime_url])), *(proxy_args or [])]
        self._spawn("proxy", args)
        wait_health(self.proxy_url)

    @property
    def runtime_url(self) -> str:
        return f"http://127.0.0.1:{self.runtime_port}"

    @property
    def gateway_url(self) -> str:
        return f"http://127.0.0.1:{self.gateway_port}"

    @property
    def proxy_url(self) -> str:
        return f"http://127.0.0.1:{self.proxy_port}"

    def _spawn(self, name: str, argv: List[str], env: Optional[Dict[str, str]] = None) -> subprocess.Popen:
        log = open(self.logs / f"{name}.log", "wb")
        proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT, env=env or self.env)
        self.procs.append(proc)
        return proc

    def stop(self) -> None:
        for proc in reversed(self.procs):
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
        for proc in self.procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(self.tmp, ignore_errors=True)


def reference_servers(fs_root: Path) -> Dict[str, Dict[str, Any]]:
    """The official reference MCP servers, installed outside the repo (see docs/qa/real-run/w4-middleware.md)."""
    base = Path(os.environ.get("NEXUS_REF_MCP", ""))
    fs = base / "node_modules/@modelcontextprotocol/server-filesystem/dist/index.js"
    mem = base / "node_modules/@modelcontextprotocol/server-memory/dist/index.js"
    if not fs.exists() or not mem.exists():
        raise FileNotFoundError("set NEXUS_REF_MCP to a folder where @modelcontextprotocol/server-filesystem and server-memory are installed")
    return {"fs": {"command": "node", "args": [str(fs), str(fs_root)]},
            "mem": {"command": "node", "args": [str(mem)]}}
