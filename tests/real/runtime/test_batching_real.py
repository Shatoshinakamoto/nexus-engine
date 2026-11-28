"""tests/real/runtime/test_batching_real.py -- RR-W1 serving: continuous batching with a real model over HTTP.

Purpose: start two real `nexus-runtime serve` processes with the same SmolLM2-135M-Instruct (Q8_0): a plain one and
one with NEXUS_BATCHING=1 and a deliberately small KV budget so that concurrent requests must queue and be preempted
(recompute). Eight different chat requests are sent at once to the batching server and each reply must equal the
reply the plain server gives when asked alone (per-request output equals serial output), streamed and non-streamed.
The test fails if the scheduler never preempted (vacuous) via the counters in /api/ps.
Inputs: $NEXUS_REAL_MODELS, $NEXUS_BIN_DIR. Loopback only (NIST SC-7). No network.
Run: python3 -I tests/real/runtime/test_batching_real.py
"""
import concurrent.futures
import http.client
import json
import os
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BIN = Path(os.environ.get("NEXUS_BIN_DIR", ROOT / "target/release"))
MODELS = Path(os.environ.get("NEXUS_REAL_MODELS", Path.home() / ".cache/nexus-real-models"))
MODEL = "smollm2"
QUESTIONS = ["What is the capital of France?", "Name three primary colors.", "Say hello in Spanish.",
             "What is 7 times 8?", "Name a planet with rings.", "What color is the sky?",
             "Who wrote Romeo and Juliet?", "What is the largest ocean?"]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(port, method, path, body=None, timeout=600):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request(method, path, body=json.dumps(body).encode() if body is not None else None,
              headers={"Content-Type": "application/json"})
    r = c.getresponse()
    text = r.read().decode()
    c.close()
    return r.status, text


def start(models_dir, extra_env):
    port = free_port()
    env = dict(os.environ)
    env.update(extra_env)
    proc = subprocess.Popen([str(BIN / "nexus-runtime"), "serve", "--models-dir", models_dir, "--port", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    for _ in range(100):
        try:
            if call(port, "GET", "/health")[0] == 200:
                return proc, port
        except OSError:
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError("server did not start")


def chat(port, q, stream=False):
    body = {"model": MODEL, "messages": [{"role": "user", "content": q}], "max_tokens": 48, "temperature": 0, "stream": stream}
    st, txt = call(port, "POST", "/v1/chat/completions", body)
    assert st == 200, txt
    if not stream:
        return json.loads(txt)["choices"][0]["message"]["content"]
    out = ""
    for line in txt.splitlines():
        if line.startswith("data: ") and line[6:] != "[DONE]":
            d = json.loads(line[6:])
            out += d["choices"][0].get("delta", {}).get("content") or ""
    return out


class BatchingReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (BIN / "nexus-runtime").exists() or not (BIN / "nexus-ollama").exists():
            raise unittest.SkipTest("release binaries missing")
        if not (MODELS / "smollm2-135m-instruct").is_dir():
            raise unittest.SkipTest("smollm2-135m-instruct not fetched")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-batch-")
        subprocess.run([str(BIN / "nexus-ollama"), "compile", str(MODELS / "smollm2-135m-instruct"), "--output",
                        str(Path(cls.tmp.name) / f"{MODEL}.nexus"), "--policy", "q8_0"], check=True, capture_output=True, timeout=600)
        cls.plain, cls.pport = start(cls.tmp.name, {"NEXUS_BATCHING": "0"})
        # 12 pages (192 tokens): a chat prompt is ~40 tokens and each reply up to 48, so 8 requests cannot all fit.
        cls.batch, cls.bport = start(cls.tmp.name, {"NEXUS_BATCHING": "1", "NEXUS_BATCH_KV_TOKENS": "192",
                                                    "NEXUS_BATCH_MAX_RUNNING": "6", "NEXUS_BATCH_PREFILL_CHUNK": "8"})
        cls.want = [chat(cls.pport, q) for q in QUESTIONS]

    @classmethod
    def tearDownClass(cls):
        for p in (cls.plain, cls.batch):
            p.terminate()
            p.wait(timeout=20)
        cls.tmp.cleanup()

    def test_concurrent_replies_equal_serial_replies(self):
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            got = list(ex.map(lambda q: chat(self.bport, q), QUESTIONS))
        self.assertEqual(got, self.want)
        st, txt = call(self.bport, "GET", "/api/ps")
        serving = json.loads(txt)["models"][0]["nexus_serving"]["batching"]
        self.assertEqual(serving["finished"], len(QUESTIONS))
        self.assertGreater(serving["preempted"], 0, "KV budget never forced a preemption: vacuous test")

    def test_streamed_replies_equal_serial_replies(self):
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            got = list(ex.map(lambda q: chat(self.bport, q, stream=True), QUESTIONS))
        self.assertEqual(got, self.want)

    def test_prompt_larger_than_budget_is_refused_not_hung(self):
        big = "word " * 400
        body = {"model": MODEL, "messages": [{"role": "user", "content": big}], "max_tokens": 4, "temperature": 0}
        st, txt = call(self.bport, "POST", "/v1/chat/completions", body, timeout=60)
        self.assertGreaterEqual(st, 400, txt)
        self.assertEqual(call(self.bport, "GET", "/health")[0], 200)

    def test_plain_server_reports_no_batching(self):
        chat(self.pport, QUESTIONS[0])
        st, txt = call(self.pport, "GET", "/api/ps")
        self.assertIsNone(json.loads(txt)["models"][0]["nexus_serving"]["batching"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
