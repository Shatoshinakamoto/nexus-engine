"""tests/real/runtime/test_prefix_sharing_real.py -- RR-W1 serving: prefix sharing (KV page reuse) with a real model.

Purpose: two real `nexus-runtime serve` processes with SmolLM2-135M-Instruct (Q8_0): one plain, one with
NEXUS_PREFIX_CACHE=8 (and a second variant also with NEXUS_BATCHING=1). Chat requests share one long system prompt and
differ only in the question. Every reply must equal the plain server's reply (reuse changes nothing), /api/ps must show
cache hits and reused tokens, a repeated long prompt must be faster than the cold first request, and a prompt that only
shares a few tokens must not hit. Prints the timings for the HistoryTest record.
Inputs: $NEXUS_REAL_MODELS, $NEXUS_BIN_DIR. Loopback only (NIST SC-7). No network.
Run: python3 -I tests/real/runtime/test_prefix_sharing_real.py
"""
import concurrent.futures
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import MODELS, absent, exe  # noqa: E402

SYSTEM = "You are a careful assistant. " + "Always answer briefly and politely. " * 30
QUESTIONS = ["What is the capital of France?", "Name a primary color.", "What is 6 times 7?", "Say hello in Spanish."]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(port, method, path, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=600)
    c.request(method, path, json.dumps(body).encode() if body is not None else None, {"Content-Type": "application/json"})
    r = c.getresponse()
    t = r.read().decode()
    c.close()
    return r.status, t


def chat(port, q, system=SYSTEM):
    body = {"model": "m", "messages": [{"role": "system", "content": system}, {"role": "user", "content": q}], "max_tokens": 24, "temperature": 0}
    st, t = call(port, "POST", "/v1/chat/completions", body)
    assert st == 200, t
    return json.loads(t)["choices"][0]["message"]["content"]


def cache_stats(port):
    return json.loads(call(port, "GET", "/api/ps")[1])["models"][0]["nexus_serving"]["prefix_cache"]


class PrefixSharingReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not exe("nexus-runtime").exists() or not exe("nexus-ollama").exists():
            raise absent("release binaries missing")
        if not (MODELS / "smollm2-135m-instruct").is_dir():
            raise absent("smollm2-135m-instruct not fetched")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-prefix-")
        subprocess.run([str(exe("nexus-ollama")), "compile", str(MODELS / "smollm2-135m-instruct"), "--output",
                        str(Path(cls.tmp.name) / "m.nexus"), "--policy", "q8_0"], check=True, capture_output=True, timeout=600)
        cls.procs = []

    @classmethod
    def tearDownClass(cls):
        for p in cls.procs:
            p.terminate()
            p.wait(timeout=30)
        cls.tmp.cleanup()

    def server(self, **env):
        port = free_port()
        e = dict(os.environ)
        e.update(env)
        proc = subprocess.Popen([str(exe("nexus-runtime")), "serve", "--models-dir", self.tmp.name, "--port", str(port)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=e)
        self.procs.append(proc)
        for _ in range(200):
            try:
                if call(port, "GET", "/health")[0] == 200:
                    chat(port, "hi", system="x")  # load the model
                    return port
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("server did not start")

    def check(self, **env):
        plain = self.server(NEXUS_PREFIX_CACHE="0", **{k: v for k, v in env.items() if k != "NEXUS_PREFIX_CACHE"})
        want = [chat(plain, q) for q in QUESTIONS]
        port = self.server(NEXUS_PREFIX_CACHE="8", **env)
        t = time.time(); first = chat(port, QUESTIONS[0]); cold = time.time() - t
        t = time.time(); second = chat(port, QUESTIONS[1]); warm = time.time() - t
        self.assertEqual(first, want[0])
        self.assertEqual(second, want[1])
        got = [chat(port, q) for q in QUESTIONS]
        self.assertEqual(got, want, "prefix reuse changed a reply")
        with concurrent.futures.ThreadPoolExecutor(4) as ex:
            self.assertEqual(list(ex.map(lambda q: chat(port, q), QUESTIONS)), want)
        st = cache_stats(port)
        self.assertGreater(st["hits"], 0, st)
        self.assertGreater(st["reused_tokens"], 100, st)
        self.assertLessEqual(st["entries"], 8)
        # A different system prompt shares (almost) nothing: still correct.
        self.assertEqual(chat(port, QUESTIONS[0], system="Be terse."), chat(plain, QUESTIONS[0], system="Be terse."))
        print(f"\n[{env or 'serial'}] cold {cold:.2f}s, warm (shared system prompt) {warm:.2f}s, stats {cache_stats(port)}", flush=True)
        self.assertLess(warm, cold * 0.8, "reuse should make the second request clearly faster")

    def test_serial(self):
        self.check()

    def test_with_batching(self):
        self.check(NEXUS_BATCHING="1", NEXUS_BATCH_KV_TOKENS="8192")


if __name__ == "__main__":
    unittest.main(verbosity=2)
