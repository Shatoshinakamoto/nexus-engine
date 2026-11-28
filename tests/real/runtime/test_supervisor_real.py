"""tests/real/runtime/test_supervisor_real.py -- RR-W1 serving: the process supervisor inside a running nexus-runtime server.

Purpose: the real `nexus-runtime serve` binary with NEXUS_SUPERVISOR_DIR and a management token. A helper process is
started through POST /v1/nexus/supervisor/start, killed with SIGKILL from outside, and the server must restart it
(new pid, restarts counter up, state "restarted") while it keeps answering /health and a real chat request (SmolLM2).
Also: the restart budget gives up on a helper that always crashes; unsafe programs, missing token and foreign Origin are
refused; with no NEXUS_SUPERVISOR_DIR every route answers 403.
Inputs: $NEXUS_REAL_MODELS (chat check; skipped when absent), $NEXUS_BIN_DIR. Loopback only (NIST SC-7). Linux/macOS.
Run: python3 -I tests/real/runtime/test_supervisor_real.py
"""
import http.client
import json
import os
import signal
import socket
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BIN = Path(os.environ.get("NEXUS_BIN_DIR", ROOT / "target/release"))
MODELS = Path(os.environ.get("NEXUS_REAL_MODELS", Path.home() / ".cache/nexus-real-models"))
TOKEN = "test-management-token-0123456789"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(port, method, path, body=None, token=TOKEN, origin=None, timeout=120):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    h = {"Content-Type": "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    if origin:
        h["Origin"] = origin
    c.request(method, path, body=json.dumps(body).encode() if body is not None else None, headers=h)
    r = c.getresponse()
    text = r.read().decode()
    c.close()
    return r.status, (json.loads(text) if text.startswith("{") else text)


def write_script(d, name, body, mode=0o755):
    p = Path(d) / name
    p.write_text("#!/bin/sh\n" + body + "\n")
    p.chmod(mode)


def start_server(models_dir, extra):
    port = free_port()
    env = dict(os.environ)
    env.update(extra)
    proc = subprocess.Popen([str(BIN / "nexus-runtime"), "serve", "--models-dir", models_dir, "--port", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    for _ in range(100):
        try:
            if call(port, "GET", "/health", token=None)[0] == 200:
                return proc, port
        except OSError:
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError("server did not start")


def alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


class SupervisorReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (BIN / "nexus-runtime").exists():
            raise unittest.SkipTest("release binary missing")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-sup-")
        cls.models = Path(cls.tmp.name) / "models"
        cls.helpers = Path(cls.tmp.name).resolve() / "helpers"
        cls.models.mkdir()
        cls.helpers.mkdir()
        cls.chat_model = (MODELS / "smollm2-135m-instruct").is_dir()
        if cls.chat_model:
            subprocess.run([str(BIN / "nexus-ollama"), "compile", str(MODELS / "smollm2-135m-instruct"), "--output",
                            str(cls.models / "smollm2.nexus"), "--policy", "q8_0"], check=True, capture_output=True, timeout=600)
        write_script(cls.helpers, "steady.sh", "exec sleep 600")
        write_script(cls.helpers, "doomed.sh", "exit 7")
        # A helper that really speaks the backend protocol: 4-byte big-endian length + JSON, answers backend.ping.
        (cls.helpers / "pinger.py").write_text(
            "#!/usr/bin/env python3\nimport json, struct, sys\n"
            "while True:\n"
            "    h = sys.stdin.buffer.read(4)\n"
            "    if len(h) < 4: break\n"
            "    req = json.loads(sys.stdin.buffer.read(struct.unpack('>I', h)[0]))\n"
            "    out = json.dumps({'jsonrpc': '2.0', 'id': req['id'], 'result': {'pong': True}}).encode()\n"
            "    sys.stdout.buffer.write(struct.pack('>I', len(out)) + out); sys.stdout.buffer.flush()\n")
        (cls.helpers / "pinger.py").chmod(0o755)
        write_script(cls.helpers, "writable.sh", "exec sleep 600", 0o777)
        cls.proc, cls.port = start_server(str(cls.models), {"NEXUS_SUPERVISOR_DIR": str(cls.helpers), "NEXUS_MANAGEMENT_TOKEN": TOKEN})

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=20)
        cls.tmp.cleanup()

    def helper(self, name):
        st, body = call(self.port, "GET", "/v1/nexus/supervisor")
        self.assertEqual(st, 200, body)
        return next((h for h in body["helpers"] if h["name"] == name), None)

    def wait(self, name, cond, secs=30):
        end = time.time() + secs
        while time.time() < end:
            h = self.helper(name)
            if h and cond(h):
                return h
            time.sleep(0.1)
        self.fail(f"condition not reached for {name}: {self.helper(name)}")

    def test_sigkilled_helper_is_restarted_while_the_server_keeps_serving(self):
        st, body = call(self.port, "POST", "/v1/nexus/supervisor/start",
                        {"name": "steady", "program": "steady.sh", "max_restarts": 5, "backoff_initial_ms": 50, "backoff_max_ms": 200})
        self.assertEqual(st, 201, body)
        pid1 = body["pid"]
        self.assertTrue(alive(pid1))
        os.kill(pid1, signal.SIGKILL)
        h = self.wait("steady", lambda h: h["restarts"] >= 1 and h["pid"] not in (None, pid1) and h["state"] == "restarted")
        self.assertTrue(alive(h["pid"]), "the restarted helper must be a live process")
        self.assertIsNone(h["last_exit_code"], "killed by a signal: no exit code")
        # A second kill is restarted too.
        os.kill(h["pid"], signal.SIGKILL)
        h2 = self.wait("steady", lambda x: x["restarts"] >= 2 and x["pid"] not in (None, h["pid"]))
        # The server is unaffected by the crashes.
        self.assertEqual(call(self.port, "GET", "/health", token=None)[0], 200)
        if self.chat_model:
            st, resp = call(self.port, "POST", "/v1/chat/completions",
                            {"model": "smollm2", "messages": [{"role": "user", "content": "What is the capital of France?"}],
                             "max_tokens": 12, "temperature": 0}, token=None)
            self.assertEqual(st, 200, resp)
            self.assertIn("Paris", resp["choices"][0]["message"]["content"])
        st, _ = call(self.port, "POST", "/v1/nexus/supervisor/stop", {"name": "steady"})
        self.assertEqual(st, 200)
        end = time.time() + 5
        while alive(h2["pid"]) and time.time() < end:
            time.sleep(0.1)
        self.assertFalse(alive(h2["pid"]), "stop must kill the helper")

    def test_health_probe_keeps_a_protocol_helper_and_replaces_a_silent_one(self):
        probe = {"health_probe": True, "health_interval_secs": 1, "health_timeout_ms": 300, "health_failures": 2,
                 "max_restarts": 5, "backoff_initial_ms": 50, "backoff_max_ms": 200}
        st, good = call(self.port, "POST", "/v1/nexus/supervisor/start", {"name": "pinger", "program": "pinger.py", **probe})
        self.assertEqual(st, 201, good)
        st, mute = call(self.port, "POST", "/v1/nexus/supervisor/start", {"name": "silent", "program": "steady.sh", **probe})
        self.assertEqual(st, 201, mute)
        h = self.wait("silent", lambda h: h["health"]["killed_unhealthy"] >= 1 and h["restarts"] >= 1 and h["pid"] != mute["pid"], 40)
        self.assertFalse(alive(mute["pid"]), "the unhealthy helper must have been killed")
        self.assertTrue(alive(h["pid"]))
        g = self.wait("pinger", lambda g: g["health"]["probes"] >= 3)
        self.assertEqual((g["health"]["last_ok"], g["health"]["killed_unhealthy"], g["pid"]), (True, 0, good["pid"]))
        self.assertEqual(g["restarts"], 0)
        # The server keeps serving; a probe setting without the opt-in is refused.
        self.assertEqual(call(self.port, "GET", "/health", token=None)[0], 200)
        self.assertEqual(call(self.port, "POST", "/v1/nexus/supervisor/start",
                              {"name": "x", "program": "steady.sh", "health_interval_secs": 3})[0], 400)
        for n in ("pinger", "silent"):
            self.assertEqual(call(self.port, "POST", "/v1/nexus/supervisor/stop", {"name": n})[0], 200)

    def test_always_crashing_helper_is_given_up(self):
        st, body = call(self.port, "POST", "/v1/nexus/supervisor/start",
                        {"name": "doomed", "program": "doomed.sh", "max_restarts": 2, "backoff_initial_ms": 20, "backoff_max_ms": 40})
        self.assertEqual(st, 201, body)
        h = self.wait("doomed", lambda h: h["state"] == "down")
        self.assertIn("restart budget spent", h["reason"])
        self.assertEqual(h["last_exit_code"], 7)
        self.assertIsNone(h["pid"])

    def test_refusals(self):
        bad = ["../steady.sh", "/bin/sh", "writable.sh", "nope.sh", ".x"]
        for prog in bad:
            st, body = call(self.port, "POST", "/v1/nexus/supervisor/start", {"name": "bad", "program": prog})
            self.assertIn(st, (400, 422), (prog, st, body))
        self.assertEqual(call(self.port, "POST", "/v1/nexus/supervisor/start", {"name": "x", "program": "steady.sh", "shell": "rm"})[0], 422)
        self.assertEqual(call(self.port, "POST", "/v1/nexus/supervisor/start", {"name": "x", "program": "steady.sh"}, token=None)[0], 401)
        self.assertEqual(call(self.port, "GET", "/v1/nexus/supervisor", token="wrong")[0], 401)
        self.assertEqual(call(self.port, "POST", "/v1/nexus/supervisor/start", {"name": "x", "program": "steady.sh"},
                              origin="https://evil.example")[0], 403)
        self.assertIsNone(self.helper("bad"))

    def test_disabled_without_directory(self):
        proc, port = start_server(str(self.models), {"NEXUS_MANAGEMENT_TOKEN": TOKEN})
        try:
            st, body = call(port, "POST", "/v1/nexus/supervisor/start", {"name": "x", "program": "steady.sh"})
            self.assertEqual(st, 403, body)
            st, body = call(port, "GET", "/v1/nexus/supervisor")
            self.assertEqual((st, body["enabled"]), (200, False))
        finally:
            proc.terminate()
            proc.wait(timeout=20)


if __name__ == "__main__":
    unittest.main(verbosity=2)
