"""tests/real/runtime/test_batched_forward_real.py -- RR-W1 serving: the batched multi-sequence weight pass on real models.

Purpose: start real `nexus-runtime serve` processes with a real compiled model (SmolLM2-135M-Instruct, and
Qwen2.5-0.5B-Instruct when fetched), one with NEXUS_BATCHED_FORWARD=0 (one token per weight pass, the old path) and one
with it on (default). Checks (1) output is IDENTICAL for a long-prompt prefill, for 8 concurrent requests under
continuous batching, and for greedy prompt-lookup speculation; (2) the batched path is measurably faster for prefill and
speculation (conservative floors so a loaded machine does not flake); prints all timings for the HistoryTest record.
Inputs: $NEXUS_REAL_MODELS, $NEXUS_BIN_DIR. Loopback only (NIST SC-7). No network.
Security: models are hard-linked into a private temp dir (the server refuses symlinks leaving models_dir, CWE-22).
Run: python3 -I tests/real/runtime/test_batched_forward_real.py
"""
import concurrent.futures
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import MODELS, absent, exe  # noqa: E402

LONG_PROMPT = "The quick brown fox jumps over the lazy dog. " * 40
REPEAT_PROMPT = "1 2 3 4 5 6 7 8 9 10 " * 4 + "1 2 3 4"
QUESTIONS = [f"Question {i}: what is {i} plus {i + 3}? Explain briefly." for i in range(8)]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(port, method, path, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=900)
    c.request(method, path, json.dumps(body).encode() if body is not None else None, {"Content-Type": "application/json"})
    r = c.getresponse()
    text = r.read().decode()
    c.close()
    return r.status, text


def gen(port, prompt, n):
    st, txt = call(port, "POST", "/v1/completions", {"model": "m", "prompt": prompt, "max_tokens": n, "temperature": 0})
    assert st == 200, txt
    return json.loads(txt)["choices"][0]["text"]


class BatchedForwardReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not exe("nexus-runtime").exists() or not exe("nexus-ollama").exists():
            raise absent("release binaries missing")
        cls.models = [m for m in ("smollm2-135m-instruct", "qwen2.5-0.5b-instruct") if (MODELS / m).is_dir()]
        if not cls.models:
            raise absent("no real model fetched")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-bf-")
        cls.dirs = {}
        for m in cls.models:
            d = Path(cls.tmp.name) / m
            d.mkdir()
            subprocess.run([str(exe("nexus-ollama")), "compile", str(MODELS / m), "--output", str(d / "m.nexus"), "--policy", "q8_0"],
                           check=True, capture_output=True, timeout=1200)
            cls.dirs[m] = d
        cls.procs = []

    @classmethod
    def tearDownClass(cls):
        for p in cls.procs:
            p.terminate()
            p.wait(timeout=30)
        cls.tmp.cleanup()

    def server(self, model, **env):
        port = free_port()
        e = dict(os.environ)
        e.update(env)
        proc = subprocess.Popen([str(exe("nexus-runtime")), "serve", "--models-dir", str(self.dirs[model]), "--port", str(port)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=e)
        self.procs.append(proc)
        for _ in range(200):
            try:
                if call(port, "GET", "/health")[0] == 200:
                    gen(port, "hi", 2)  # load + warm the model
                    return proc, port
            except OSError:
                time.sleep(0.1)
        proc.kill()
        raise RuntimeError("server did not start")

    def measure(self, model, flag, spec):
        env = {"NEXUS_BATCHED_FORWARD": flag, "NEXUS_BATCHING": "1", "NEXUS_BATCH_KV_TOKENS": "8192", "NEXUS_BATCH_MAX_RUNNING": "8"}
        proc, port = self.server(model, **env)
        t = time.time(); pre_text = gen(port, LONG_PROMPT, 2); pre = time.time() - t
        t = time.time()
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            outs = list(ex.map(lambda q: gen(port, q, 32), QUESTIONS))
        conc = time.time() - t
        proc.terminate(); proc.wait(timeout=30)
        proc, port = self.server(model, NEXUS_BATCHED_FORWARD=flag, NEXUS_BATCHING="0", NEXUS_SPECULATIVE="prompt-lookup")
        t = time.time(); spec_text = gen(port, REPEAT_PROMPT, 64); sp = time.time() - t
        proc.terminate(); proc.wait(timeout=30)
        return {"prefill_s": pre, "concurrent_s": conc, "spec_s": sp, "texts": (pre_text, outs, spec_text)}

    def test_identical_output_and_faster(self):
        for model in self.models:
            with self.subTest(model=model):
                serial, batched = self.measure(model, "0", False), self.measure(model, "1", True)
                self.assertEqual(serial["texts"], batched["texts"], "batched weight pass changed the output")
                gain = {k: serial[k] / batched[k] for k in ("prefill_s", "concurrent_s", "spec_s")}
                print(f"\n[{model}] serial {serial['prefill_s']:.2f}/{serial['concurrent_s']:.2f}/{serial['spec_s']:.2f}s "
                      f"batched {batched['prefill_s']:.2f}/{batched['concurrent_s']:.2f}/{batched['spec_s']:.2f}s "
                      f"gain prefill x{gain['prefill_s']:.2f} concurrent x{gain['concurrent_s']:.2f} speculative x{gain['spec_s']:.2f}",
                      flush=True)
                self.assertGreater(gain["prefill_s"], 1.5)
                self.assertGreater(gain["spec_s"], 1.3)
                self.assertGreater(gain["concurrent_s"], 1.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
