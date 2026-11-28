"""tests/real/runtime/test_faults_real.py -- RR-W1: sampler controls, route sweep and fault injection on the real server.

Real model: SmolLM2-135M-Instruct compiled to Q8_0. Checks (a) sampler controls take effect (top_k=1 equals greedy,
seeds change high-temperature output, repetition penalty changes repeats, out-of-range values are refused), (b) every
route the router declares answers an empty or invalid body without a 5xx and without killing the server, (c) faults:
SIGKILL mid-generation then restart, truncated and bit-flipped model files fail closed while a good model keeps
working, a second server on the same port exits non-zero.
Run: python3 -I tests/real/runtime/test_faults_real.py
"""
import http.client
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BIN = Path(os.environ.get("NEXUS_BIN_DIR", ROOT / "target/release"))
MODELS = Path(os.environ.get("NEXUS_REAL_MODELS", Path.home() / ".cache/nexus-real-models"))
CHAT = [{"role": "user", "content": "Tell me a short story about a robot."}]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(port, method, path, body=None, raw=None, timeout=300):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    c.request(method, path, body=data, headers={"Content-Type": "application/json"})
    r = c.getresponse()
    txt = r.read().decode("utf-8", "replace")
    c.close()
    return r.status, txt


def start(models_dir, port):
    p = subprocess.Popen([str(BIN / "nexus-runtime"), "serve", "--models-dir", str(models_dir), "--port", str(port)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        if p.poll() is not None:
            return p
        try:
            if call(port, "GET", "/health", timeout=2)[0] == 200:
                return p
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("server did not start")


class FaultsReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (BIN / "nexus-runtime").exists() or not (BIN / "nexus-ollama").exists():
            raise unittest.SkipTest("release binaries missing")
        if not (MODELS / "smollm2-135m-instruct").is_dir():
            raise unittest.SkipTest("smollm2-135m-instruct not fetched")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-faults-")
        cls.dir = Path(cls.tmp.name)
        subprocess.run([str(BIN / "nexus-ollama"), "compile", str(MODELS / "smollm2-135m-instruct"), "--output", str(cls.dir / "good.nexus"),
                        "--policy", "q8_0"], check=True, capture_output=True, timeout=600)
        cls.port = free_port()
        cls.proc = start(cls.dir, cls.port)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=20)
        cls.tmp.cleanup()

    def chat(self, **kw):
        return call(self.port, "POST", "/v1/chat/completions", {"model": "good", "messages": CHAT, "max_tokens": 24, **kw})

    def text(self, **kw):
        st, txt = self.chat(**kw)
        self.assertEqual(st, 200, txt)
        return json.loads(txt)["choices"][0]["message"]["content"]

    # ---- sampler -------------------------------------------------------------------------------------------
    def test_top_k_1_equals_greedy_and_temperature_zero_ignores_seed(self):
        greedy = self.text(temperature=0)
        self.assertEqual(self.text(temperature=1.0, top_k=1, seed=3), greedy)
        self.assertEqual(self.text(temperature=0, seed=1), self.text(temperature=0, seed=999))

    def test_seed_changes_hot_sampling(self):
        outs = {self.text(temperature=1.5, top_p=1.0, top_k=0, seed=s) for s in range(1, 5)}
        self.assertGreater(len(outs), 1, "four seeds at temperature 1.5 produced identical text")

    def test_repetition_penalty_reduces_repeats(self):
        msgs = [{"role": "user", "content": "Count from 1 to 30 separated by commas."}]
        def run(rp):
            st, txt = call(self.port, "POST", "/v1/chat/completions", {"model": "good", "messages": msgs, "max_tokens": 80, "temperature": 0, "repetition_penalty": rp})
            self.assertEqual(st, 200, txt)
            return json.loads(txt)["choices"][0]["message"]["content"]
        base, penalised = run(1.0), run(1.8)
        self.assertNotEqual(base, penalised, "repetition_penalty had no effect on a repetitive continuation")

    def test_out_of_range_sampler_values_are_refused(self):
        for kw in ({"temperature": -1}, {"top_p": 2.0}, {"temperature": "hot"}, {"max_tokens": 10**9}):
            st, _ = self.chat(**kw)
            self.assertIn(st, (400, 422), kw)
        self.assertEqual(call(self.port, "GET", "/health")[0], 200)

    # ---- route sweep ---------------------------------------------------------------------------------------
    def test_every_declared_route_survives_empty_and_garbage_bodies(self):
        src = (ROOT / "crates/nexus-runtime/src/server.rs").read_text()
        # The shutdown route is tested on its own (test_shutdown_route_*): the sweep must not stop the server.
        routes = sorted(set(re.findall(r'\.route\(\s*"(/[^"]*)"', src)) - {"/v1/nexus/shutdown"})
        self.assertGreater(len(routes), 100)
        five = []
        for path in routes:
            concrete = re.sub(r":[A-Za-z_]+", "x", path)
            for method, body in (("GET", None), ("POST", b"{}"), ("POST", b"[1,2")):
                try:
                    st, _ = call(self.port, method, concrete, raw=body, timeout=60)
                except OSError as e:
                    five.append((method, concrete, repr(e)))
                    continue
                if st >= 500 and st != 501:
                    five.append((method, concrete, st))
        self.assertEqual(five, [], f"{len(five)} route(s) answered 5xx or dropped the connection")
        self.assertEqual(call(self.port, "GET", "/health")[0], 200)

    # ---- graceful stop (Windows has no SIGTERM; W7 saw a forced kill after 5 s) -------------------------------

    def _shutdown_case(self, binary, args, path, env_token=None):
        port = free_port()
        env = dict(os.environ)
        env.pop("NEXUS_MANAGEMENT_TOKEN", None)
        if env_token:
            env["NEXUS_MANAGEMENT_TOKEN"] = env_token
        p = subprocess.Popen([str(BIN / binary), *args, "--port", str(port)], env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(100):
                try:
                    if call(port, "GET", "/health", timeout=2)[0] == 200:
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                self.fail(f"{binary} did not start")
            if env_token:
                # No token and a foreign Origin must both be refused and must not stop the server.
                self.assertEqual(call(port, "POST", path)[0], 401)
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                c.request("POST", path, headers={"Origin": "https://evil.example", "Authorization": f"Bearer {env_token}"})
                self.assertEqual(c.getresponse().status, 403)
                c.close()
                self.assertIsNone(p.poll())
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                c.request("POST", path, headers={"Authorization": f"Bearer {env_token}"})
                st = c.getresponse().status
                c.close()
            else:
                st = call(port, "POST", path)[0]
            self.assertEqual(st, 202)
            t0 = time.time()
            self.assertEqual(p.wait(timeout=10), 0, "graceful stop must exit 0")
            self.assertLess(time.time() - t0, 5)
        finally:
            if p.poll() is None:
                p.kill()

    def test_shutdown_route_stops_runtime_gracefully(self):
        self._shutdown_case("nexus-runtime", ["serve", "--models-dir", str(self.dir)], "/v1/nexus/shutdown")

    def test_shutdown_route_runtime_needs_token_and_local_origin(self):
        self._shutdown_case("nexus-runtime", ["serve", "--models-dir", str(self.dir)], "/v1/nexus/shutdown", "tok-" + "x" * 24)

    def test_shutdown_route_stops_proxy_gracefully(self):
        self._shutdown_case("nexus-proxy", [], "/nexus/shutdown")

    def test_shutdown_route_proxy_needs_token_and_local_origin(self):
        self._shutdown_case("nexus-proxy", [], "/nexus/shutdown", "tok-" + "y" * 24)

    # ---- faults --------------------------------------------------------------------------------------------
    def test_corrupt_models_fail_closed_and_good_model_keeps_working(self):
        good = self.dir / "good.nexus"
        data = good.read_bytes()
        (self.dir / "trunc.nexus").write_bytes(data[: len(data) // 2])
        flipped = bytearray(data)
        flipped[len(flipped) // 2] ^= 1
        (self.dir / "flip.nexus").write_bytes(bytes(flipped))
        (self.dir / "garbage.nexus").write_bytes(b"NOT A MODEL" * 100)
        for name in ("trunc", "flip", "garbage"):
            st, txt = call(self.port, "POST", "/v1/chat/completions", {"model": name, "messages": CHAT, "max_tokens": 4})
            self.assertIn(st, (400, 404, 422, 500), (name, st))
            self.assertNotIn("panicked", txt)
            self.assertGreaterEqual(st, 400, name)
        self.assertEqual(self.chat(temperature=0)[0], 200)

    def test_sigkill_mid_generation_then_restart(self):
        port = free_port()
        p = start(self.dir, port)
        s = socket.create_connection(("127.0.0.1", port), timeout=30)
        body = json.dumps({"model": "good", "messages": CHAT, "max_tokens": 400, "stream": True}).encode()
        s.sendall(b"POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        s.recv(100)
        p.send_signal(signal.SIGKILL)
        p.wait(timeout=20)
        s.close()
        p2 = start(self.dir, port)
        try:
            st, txt = call(port, "POST", "/v1/chat/completions", {"model": "good", "messages": CHAT, "max_tokens": 4, "temperature": 0})
            self.assertEqual(st, 200, txt)
        finally:
            p2.terminate()
            p2.wait(timeout=20)

    def test_second_server_on_same_port_exits_nonzero(self):
        p = subprocess.Popen([str(BIN / "nexus-runtime"), "serve", "--models-dir", str(self.dir), "--port", str(self.port)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            rc = p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            p.kill()
            self.fail("second server kept running on a taken port")
        self.assertNotEqual(rc, 0)
        self.assertEqual(call(self.port, "GET", "/health")[0], 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
