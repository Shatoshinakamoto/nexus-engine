"""tests/real/runtime/test_server_real.py -- RR-W1 L2: the real nexus-runtime HTTP server with a real model.

Starts `nexus-runtime serve` on an ephemeral loopback port with a real compiled SmolLM2-135M-Instruct (Q8_0) and checks
behaviour a mock could not produce: greedy equality across routes, seed determinism, stop sequences, max_tokens,
SSE and NDJSON streaming framing, early client disconnect, concurrent requests, embeddings, /api/ps, and fail-closed
answers to hostile input (path traversal in model name, bad JSON, wrong content type, oversized body).
Skips with a reason when binaries or models are missing. Security: loopback bind only (NIST SC-7), no auth needed.
Run: python3 -I tests/real/runtime/test_server_real.py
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
CHAT = [{"role": "user", "content": "What is the capital of France? Answer in one word."}]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ServerReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (BIN / "nexus-runtime").exists() or not (BIN / "nexus-ollama").exists():
            raise unittest.SkipTest("release binaries missing")
        if not (MODELS / "smollm2-135m-instruct").is_dir():
            raise unittest.SkipTest("smollm2-135m-instruct not fetched")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-srv-")
        subprocess.run([str(BIN / "nexus-ollama"), "compile", str(MODELS / "smollm2-135m-instruct"), "--output",
                        str(Path(cls.tmp.name) / f"{MODEL}.nexus"), "--policy", "q8_0"], check=True, capture_output=True, timeout=600)
        cls.port = free_port()
        cls.proc = subprocess.Popen([str(BIN / "nexus-runtime"), "serve", "--models-dir", cls.tmp.name, "--port", str(cls.port)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                if cls.call("GET", "/health")[0] == 200:
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("server did not start")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=20)
        cls.tmp.cleanup()

    @classmethod
    def call(cls, method, path, body=None, headers=None, raw=None, timeout=300):
        c = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=timeout)
        h = {"Content-Type": "application/json"} if headers is None else headers
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        text = r.read().decode("utf-8", "replace")
        c.close()
        return r.status, text

    def chat(self, **kw):
        body = {"model": MODEL, "messages": CHAT, "max_tokens": 12, "temperature": 0, **kw}
        st, txt = self.call("POST", "/v1/chat/completions", body)
        self.assertEqual(st, 200, txt)
        return json.loads(txt)

    def test_greedy_is_deterministic_and_answers(self):
        a, b = self.chat(), self.chat()
        self.assertEqual(a["choices"][0]["message"]["content"], b["choices"][0]["message"]["content"])
        self.assertIn("Paris", a["choices"][0]["message"]["content"])
        self.assertEqual(a["usage"]["prompt_tokens"] + a["usage"]["completion_tokens"], a["usage"]["total_tokens"])

    def test_chat_stops_at_end_of_turn_not_length(self):
        r = self.chat(max_tokens=64)
        self.assertEqual(r["choices"][0]["finish_reason"], "stop")

    def test_max_tokens_is_honoured(self):
        r = self.chat(messages=[{"role": "user", "content": "Count from 1 to 100."}], max_tokens=5)
        self.assertEqual(r["usage"]["completion_tokens"], 5)
        self.assertEqual(r["choices"][0]["finish_reason"], "length")

    def test_seeded_sampling_is_reproducible_and_differs_from_greedy_possible(self):
        kw = dict(messages=[{"role": "user", "content": "Tell me a short story."}], temperature=1.0, max_tokens=16, seed=7)
        a, b = self.chat(**kw), self.chat(**kw)
        self.assertEqual(a["choices"][0]["message"]["content"], b["choices"][0]["message"]["content"])

    def test_stop_sequence_truncates(self):
        full = self.chat(messages=[{"role": "user", "content": "Count from 1 to 20 separated by commas."}], max_tokens=40)["choices"][0]["message"]["content"]
        self.assertIn("5", full)
        cut = self.chat(messages=[{"role": "user", "content": "Count from 1 to 20 separated by commas."}], max_tokens=40, stop=["5"])["choices"][0]["message"]["content"]
        self.assertNotIn("5", cut)
        self.assertTrue(full.startswith(cut))

    def test_sse_stream_framing_and_equals_nonstream(self):
        want = self.chat()["choices"][0]["message"]["content"]
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=300)
        c.request("POST", "/v1/chat/completions", json.dumps({"model": MODEL, "messages": CHAT, "max_tokens": 12, "temperature": 0, "stream": True}),
                  {"Content-Type": "application/json"})
        r = c.getresponse()
        self.assertEqual(r.status, 200)
        self.assertIn("text/event-stream", r.getheader("Content-Type"))
        lines = [l for l in r.read().decode().split("\n\n") if l.strip()]
        c.close()
        self.assertEqual(lines[-1].strip(), "data: [DONE]")
        deltas = [json.loads(l[len("data: "):])["choices"][0]["delta"].get("content", "") for l in lines[:-1]]
        self.assertEqual("".join(deltas), want)

    def test_ollama_ndjson_stream(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=300)
        c.request("POST", "/api/chat", json.dumps({"model": MODEL, "messages": CHAT, "stream": True, "options": {"num_predict": 12, "temperature": 0}}),
                  {"Content-Type": "application/json"})
        r = c.getresponse()
        self.assertEqual(r.status, 200)
        rows = [json.loads(l) for l in r.read().decode().splitlines() if l.strip()]
        c.close()
        self.assertTrue(rows[-1]["done"])
        self.assertTrue(all(not x["done"] for x in rows[:-1]))
        self.assertIn("Paris", "".join(x["message"]["content"] for x in rows if not x["done"]))

    def test_client_disconnect_does_not_wedge_server(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=30)
        body = json.dumps({"model": MODEL, "messages": [{"role": "user", "content": "Write a long essay."}], "max_tokens": 200, "stream": True}).encode()
        s.sendall(b"POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        s.recv(200)
        s.close()  # abrupt close while generating
        self.assertEqual(self.call("GET", "/health")[0], 200)
        self.assertIn("Paris", self.chat()["choices"][0]["message"]["content"])

    def test_concurrent_requests_all_correct(self):
        with concurrent.futures.ThreadPoolExecutor(4) as ex:
            outs = list(ex.map(lambda _: self.chat()["choices"][0]["message"]["content"], range(4)))
        self.assertEqual(len(set(outs)), 1)

    def test_ollama_routes_embed_and_ps(self):
        st, txt = self.call("POST", "/api/embed", {"model": MODEL, "input": ["hello", "world"]})
        self.assertEqual(st, 200, txt)
        d = json.loads(txt)
        self.assertEqual(len(d["embeddings"]), 2)
        self.assertEqual(len(d["embeddings"][0]), 576)
        st, txt = self.call("GET", "/api/ps")
        self.assertEqual(st, 200)
        self.assertIn(MODEL, [m["name"] for m in json.loads(txt)["models"]])
        st, txt = self.call("POST", "/v1/embeddings", {"model": MODEL, "input": "hello"})
        self.assertEqual(st, 200, txt)
        self.assertEqual(json.loads(txt)["data"][0]["embedding"], d["embeddings"][0])

    def test_hostile_input_fails_closed(self):
        for body in ({"model": "../../etc/passwd", "messages": CHAT}, {"model": "nope", "messages": CHAT}, {"model": MODEL}, {"model": MODEL, "messages": []}):
            st, _ = self.call("POST", "/v1/chat/completions", body)
            self.assertIn(st, (400, 404, 422), body)
        self.assertIn(self.call("POST", "/v1/chat/completions", raw=b"{not json")[0], (400, 415, 422))
        self.assertIn(self.call("POST", "/v1/chat/completions", raw=b"x", headers={"Content-Type": "text/plain"})[0], (400, 415, 422))
        # Oversized body (above the 4 MiB default cap): refused with 413, or the connection is closed before the body
        # is fully sent (also a refusal). Either way no model work may start and the server must stay healthy.
        try:
            st, _ = self.call("POST", "/v1/chat/completions", raw=b'{"model":"%s","messages":[{"role":"user","content":"%s"}]}' % (MODEL.encode(), b"a" * (6 * 1024 * 1024)))
            self.assertEqual(st, 413)
        except (BrokenPipeError, ConnectionResetError):
            pass
        self.assertEqual(self.call("GET", "/health")[0], 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
