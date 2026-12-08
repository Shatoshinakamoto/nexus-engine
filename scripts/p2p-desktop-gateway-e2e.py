#!/usr/bin/env python3
"""
File: scripts/p2p-desktop-gateway-e2e.py
Purpose: End-to-end check of the NEXUS Desktop P2P control routes against REAL P2P-AI programs (p2p porting plan,
         Phase A step 3 and Phase B step 2): a real Go gateway (own test CA, admin API on loopback, node approval
         on), the NEXUS runtime with --enable-p2p-control, and the real Go node run by the runtime's supervisor.
         Steps: create a user API key (secret only in an owner-only file), list keys, issue a join file, prepare and
         start the node from that join file, see it attach, read its live readings, approve it, revoke it, delete
         the key, stop the node.
Inputs:  --p2p-ai (a P2P-AI checkout; the Go gateway, node and the ingress gencert tool are built from it),
         --runtime (a built nexus-runtime binary), --work (an empty scratch folder; default a new temp folder).
Outputs: PASS/FAIL lines and a JSON summary on stdout (no secrets); exit 0 only when every check passed.
Security:
  - Every listener is 127.0.0.1 only; the test CA's key is deleted once the certificate exists (as P2P-AI's own
    remote_gateway_e2e.py does); keys and tokens are fresh CSPRNG values (secrets.token_urlsafe), written 0600, never
    printed (CWE-532); child processes get a minimal environment (no inherited secrets).
  - Subprocesses run from argument lists, never a shell (CWE-78).
  - Ports 8090 (the join file's fixed node port) and two free ports are used; the script refuses to run if 8090 is busy.
Dependencies: Python 3 standard library only; Go (to build the P2P-AI programs).
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

GATEWAY_ID = "nexus-desktop-e2e-gw"
NODE_PORT = 8090


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def port_busy(port: int) -> bool:
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", port))
            return False
        except OSError:
            return True


def call(base: str, method: str, path: str, body: dict | None = None, bearer: str = "",
         ctx: ssl.SSLContext | None = None) -> tuple[int, dict]:
    """One request to the runtime (or, over TLS with the test CA in ctx, the gateway's API) on loopback;
    returns (status, JSON or {})."""
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, method=method)
    if bearer:
        req.add_header("Authorization", "Bearer " + bearer)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30, context=ctx) as r:  # noqa: S310 - loopback URL built here
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {}


def wait_for(fn, seconds: float) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        try:
            if fn():
                return True
        except OSError:
            pass
        time.sleep(0.5)
    return False


MCP_TOOLS = {"tools": [{"server_name": "notes", "tool_name": "find", "side_effect_level": "readonly",
                         "one_line_purpose": "Find notes", "full_schema_json": "{\"type\":\"object\"}"}]}


def mcp_stand_in(token: str) -> tuple[str, ThreadingHTTPServer]:
    """A loopback stand-in for the NEXUS MCP gateway's /v1/tools (the real one needs MCP servers to host).

    SECURITY: 127.0.0.1 only; bearer token checked with a constant-time compare (CWE-306, CWE-208).
    """
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def do_GET(self):
            ok = secrets.compare_digest(self.headers.get("Authorization", ""), "Bearer " + token)
            body = json.dumps(MCP_TOOLS if ok and self.path == "/v1/tools" else {"error": "no"}).encode()
            self.send_response(200 if ok and self.path == "/v1/tools" else 401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{srv.server_address[1]}", srv


def env_min(work: Path, extra: dict[str, str]) -> dict[str, str]:
    """A minimal child environment (SECURITY: nothing inherited but PATH)."""
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(work), "TMPDIR": str(work / "tmp"), **extra}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[2])
    ap.add_argument("--p2p-ai", required=True, type=Path)
    ap.add_argument("--runtime", required=True, type=Path)
    ap.add_argument("--work", type=Path)
    args = ap.parse_args()
    if port_busy(NODE_PORT):
        print(f"port {NODE_PORT} is busy; the join file's node port must be free", file=sys.stderr)
        return 2
    work = (args.work or Path(tempfile.mkdtemp(prefix="nexus-p2p-e2e-"))).resolve()
    (work / "tmp").mkdir(parents=True, exist_ok=True)
    bindir, setup, models = work / "bin", work / "setup", work / "models"
    for d in (bindir, setup / "secrets", setup / "gateway", models):
        d.mkdir(parents=True, exist_ok=True)
    results: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> bool:
        results.append((name, ok, detail))
        print(("PASS " if ok else "FAIL ") + name + (f" ({detail})" if detail else ""))
        return ok

    procs: list[subprocess.Popen] = []
    try:
        # 1. Build the P2P-AI programs.
        p2p = args.p2p_ai.resolve()
        for argv, cwd, extra in [
            (["go", "build", "-trimpath", "-o", str(bindir / "p2p-gateway"), "./cmd/gateway"], p2p / "P2P-AI-Gateways/Go", {}),
            (["go", "build", "-trimpath", "-o", str(bindir / "p2p-node"), "./cmd/p2pnode"], p2p / "P2P-AI-Nodes/Go", {}),
            (["go", "build", "-trimpath", "-o", str(work / "gencert"), "main.go", "gencert.go"], p2p / "deploy/ingress", {"GO111MODULE": "off"}),
        ]:
            r = subprocess.run(argv, cwd=cwd, env={**os.environ, **extra}, capture_output=True, text=True)
            if not check("build " + Path(argv[4]).name, r.returncode == 0, r.stderr[-300:]):
                return 1
        # 2. Test CA and certificate for 127.0.0.1 (one day); the CA key is removed once used.
        tls = setup / "tls"
        r = subprocess.run([str(work / "gencert"), "gencert", "--dir", str(tls), "--names", "127.0.0.1", "--days", "1"],
                           capture_output=True, text=True, env=env_min(work, {}))
        if not check("test certificate", r.returncode == 0, r.stderr[-300:]):
            return 1
        (tls / "ca" / "ca.key").unlink(missing_ok=True)
        shutil.copy(tls / "ca" / "ca.pem", setup / "gateway" / "ca.pem")
        # 3. The setup folder the desktop core reads (same layout as deploy/volunteer after setup.sh).
        admin, enroll, signing = (secrets.token_urlsafe(32) for _ in range(3))
        api_port = free_port()
        for name, text in [("admin_key", admin), ("enroll_token", enroll)]:
            p = setup / "secrets" / name
            p.write_text(text)
            p.chmod(0o600)
        (setup / ".env").write_text(
            f"P2P_GATEWAY_ID={GATEWAY_ID}\nP2P_PUBLIC_HOST=127.0.0.1\nGATEWAY_API_PORT={api_port}\n")
        (setup / "setup.sh").write_text("#!/bin/sh\n# placeholder: the runtime only checks that this is a setup folder\n")
        # 4. Start the gateway: admin API and node port on loopback, approval required.
        gw_env = env_min(work, {
            "GATEWAY_LISTEN": f"127.0.0.1:{api_port}", "GATEWAY_ID": GATEWAY_ID, "GATEWAY_ADMIN_KEY": admin,
            "GATEWAY_ENROLL_TOKEN": enroll, "GATEWAY_SIGNING_KEY": signing,
            "GATEWAY_NODE_LISTEN": f"127.0.0.1:{NODE_PORT}", "GATEWAY_NODE_REQUIRE_APPROVAL": "true",
            "GATEWAY_TOOL_SHARES": "on",
            "GATEWAY_TLS_CERT": str(tls / "server" / "tls.crt"), "GATEWAY_TLS_KEY": str(tls / "server" / "tls.key"),
            "GATEWAY_NODE_KEY_FILE": str(work / "gateway-node.key"),
            "GATEWAY_NODE_PUBKEY_FILE": str(setup / "gateway" / "gateway_public_key_hex"),
            "GATEWAY_ATTACHMENT_DIR": str(work / "attachments"), "GATEWAY_WORKSPACE_DIR": str(work / "workspaces"),
        })
        gw_log = open(work / "gateway.log", "wb")
        procs.append(subprocess.Popen([str(bindir / "p2p-gateway")], cwd=work, env=gw_env, stdin=subprocess.DEVNULL,
                                      stdout=gw_log, stderr=subprocess.STDOUT))
        if not check("gateway started", wait_for(lambda: (setup / "gateway" / "gateway_public_key_hex").exists(), 30)):
            return 1
        # 5. Start the NEXUS runtime with P2P control, the gateway setup folder and the supervisor folder.
        rt_port = free_port()
        mcp_token = secrets.token_urlsafe(32)
        mcp_url, mcp_srv = mcp_stand_in(mcp_token)
        rt_env = env_min(work, {"NEXUS_P2P_GATEWAY_SETUP_DIR": str(setup), "NEXUS_SUPERVISOR_DIR": str(bindir),
                                "NEXUS_SUPERVISOR_SWEEP": "0", "NEXUS_MCP_GATEWAY_URL": mcp_url,
                                "NEXUS_MCP_GATEWAY_TOKEN": mcp_token})
        rt_log = open(work / "runtime.log", "wb")
        procs.append(subprocess.Popen([str(args.runtime.resolve()), "serve", "--models-dir", str(models), "--host", "127.0.0.1",
                                       "--port", str(rt_port), "--enable-p2p-control"], cwd=work, env=rt_env,
                                      stdin=subprocess.DEVNULL, stdout=rt_log, stderr=subprocess.STDOUT))
        base = f"http://127.0.0.1:{rt_port}"
        if not check("runtime started", wait_for(lambda: call(base, "GET", "/health")[0] == 200, 60)):
            return 1
        st, v = call(base, "GET", "/v1/nexus/p2p/control/gateway")
        check("gateway configured", st == 200 and v.get("configured") is True, str(v))
        # 6. API key issuance: the secret goes only to an owner-only file.
        st, v = call(base, "POST", "/v1/nexus/p2p/control/gateway/keys/create", {"name": "e2e user", "min_trust": "private"})
        key_file = Path(v.get("file", "/nonexistent"))
        ok = st == 200 and key_file.is_file() and "P2P_API_KEY=p2p-" in key_file.read_text()
        ok = ok and stat.S_IMODE(key_file.stat().st_mode) == 0o600 and "p2p-" not in json.dumps(v.get("key", {}))
        check("key created, secret only in a 0600 file", ok, f"status {st}")
        key_id = v.get("key", {}).get("id", "")
        st, v = call(base, "GET", "/v1/nexus/p2p/control/gateway/keys")
        check("key listed without its secret", st == 200 and any(k.get("id") == key_id for k in v.get("keys", []))
              and "P2P_API_KEY" not in json.dumps(v), f"status {st}")
        # 7. Join file issuance, then the node joins with it.
        st, v = call(base, "POST", "/v1/nexus/p2p/control/gateway/join-file", {"hours": 1})
        join_file = Path(v.get("file", "/nonexistent"))
        check("join file issued (path only)", st == 200 and join_file.is_file() and enroll not in json.dumps(v)
              and stat.S_IMODE(join_file.stat().st_mode) == 0o600, f"status {st}")
        st, v = call(base, "POST", "/v1/nexus/p2p/control/node/prepare",
                     {"join_text": join_file.read_text(), "node_name": "nexus-desktop-e2e", "models": ["qwen2.5:0.5b"],
                      "status_port": free_port()})
        check("node prepared", st == 200, str(v))
        st, v = call(base, "POST", "/v1/nexus/p2p/control/node/start", {})
        check("node started under the supervisor", st == 201, str(v)[:300])
        peer = {}

        def attached() -> bool:
            s, a = call(base, "GET", "/v1/nexus/p2p/control/gateway/nodes")
            nodes = [n for n in a.get("nodes", []) if str(n.get("node_name", "")).startswith("nexus-desktop-e2e")]
            if s == 200 and nodes:
                peer.update(nodes[0])
                return True
            return False
        check("node attached and waits for approval", wait_for(attached, 60) and peer.get("approved") is False, str(peer)[:200])
        live = {}

        def has_live() -> bool:
            # The runtime reads the node's own loopback status server (Phase D live bounds); poll until it answers.
            s, n = call(base, "GET", "/v1/nexus/p2p/control/node")
            if s == 200 and isinstance(n.get("live"), dict) and n["live"].get("hardware") is not None:
                live.update(n["live"])
                return True
            return False
        check("node live readings (hardware + bounds) reach the desktop",
              wait_for(has_live, 30) and live.get("limits", {}).get("max_gpu_util_pct") == 95, str(live)[:200])
        pid = peer.get("peer_id", "")
        st, v = call(base, "POST", "/v1/nexus/p2p/control/gateway/nodes/approve", {"peer_id": pid, "trust": "private"})
        ok = st == 200 and wait_for(lambda: attached() and peer.get("approved") is True, 20)
        check("node approved", ok, f"status {st}")
        st, v = call(base, "POST", "/v1/nexus/p2p/control/gateway/nodes/revoke", {"peer_id": pid})
        ok = st == 200 and wait_for(lambda: attached() and peer.get("approved") is False, 20)
        check("node approval revoked", ok, f"status {st}")
        st, v = call(base, "POST", "/v1/nexus/p2p/control/gateway/nodes/approve", {"peer_id": "../../v1/admin/keys"})
        check("malformed peer id refused", st == 400, f"status {st}")
        # Phase 10: share a local tool into a project on the real gateway (GATEWAY_TOOL_SHARES=on), see the
        # connector's heartbeat reach it, then stop. Calls need an agent run with a model (PC check NR-21a).
        user_key = next((ln.split("=", 1)[1].strip() for ln in key_file.read_text().splitlines() if ln.startswith("P2P_API_KEY=")), "")
        gw_api = f"https://127.0.0.1:{api_port}"
        ca_pem = (setup / "gateway" / "ca.pem").read_text()
        # SECURITY: the gateway API is TLS; trust only the test CA (verification stays on, CWE-295).
        gw_ctx = ssl.create_default_context(cadata=ca_pem)
        st, proj = call(gw_api, "POST", "/v1/projects", {"name": "e2e share"}, bearer=user_key, ctx=gw_ctx)
        check("project created on the gateway", st == 201 and bool(proj.get("id")), f"status {st} {str(proj)[:160]}")
        st, v = call(base, "GET", "/v1/nexus/p2p/control/tool-share/local-tools")
        check("local MCP tools listed", st == 200 and any(t.get("shareable") and t.get("level") == "readonly"
                                                          for t in v.get("tools", [])), str(v)[:200])
        st, v = call(base, "POST", "/v1/nexus/p2p/control/tool-share/start",
                     {"gateway_url": gw_api, "api_key": user_key, "ca_pem": ca_pem, "project_id": proj.get("id", ""), "name": "e2e",
                      "tools": [{"server": "notes", "tool": "find"}]})
        share_id = v.get("id", "")
        check("tool share started on the real gateway, key not echoed", st == 201 and share_id.startswith("shr_")
              and user_key not in json.dumps(v), f"status {st} {str(v)[:120]}")
        seen = {}

        def polled() -> bool:
            s, sh = call(gw_api, "GET", f"/v1/tool-shares/{share_id}", bearer=user_key, ctx=gw_ctx)
            seen.update(sh)
            return s == 200 and sh.get("last_poll_at", 0) > 0
        check("gateway sees the share's tools and the connector's heartbeat",
              wait_for(polled, 20) and seen.get("tools", [{}])[0].get("name") == "peer_e2e__notes__find", str(seen)[:200])
        st, v = call(base, "GET", "/v1/nexus/p2p/control/tool-share")
        check("status shows the running share without the key",
              st == 200 and any(s.get("id") == share_id and s.get("state") == "running" for s in v.get("shares", []))
              and user_key not in json.dumps(v), str(v)[:200])
        st, v = call(base, "POST", "/v1/nexus/p2p/control/tool-share/stop", {"id": share_id})
        check("tool share stopped and deleted on the gateway", st == 200 and wait_for(
            lambda: call(gw_api, "GET", f"/v1/tool-shares/{share_id}", bearer=user_key, ctx=gw_ctx)[0] == 404, 40), f"status {st}")
        mcp_srv.shutdown()
        st, v = call(base, "POST", "/v1/nexus/p2p/control/gateway/keys/delete", {"id": key_id})
        check("key deleted", st == 200, f"status {st}")
        st, v = call(base, "POST", "/v1/nexus/p2p/control/node/stop", {})
        check("node stopped", st == 200, f"status {st}")
    finally:
        for p in reversed(procs):
            p.terminate()
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
    passed = sum(1 for _, ok, _ in results if ok)
    print(json.dumps({"passed": passed, "failed": len(results) - passed, "work": str(work)}))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
