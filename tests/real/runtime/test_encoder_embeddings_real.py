"""tests/real/runtime/test_encoder_embeddings_real.py -- NRT-2b: BERT-family embedding models through the server.

Purpose: prove that `/v1/embeddings` and Ollama `/api/embed` on a `nomic-bert` or `bert` GGUF loaded directly by the
real `nexus-runtime serve` binary run the native encoder (crates/nexus-runtime/src/encoder_bert.rs) with no Ollama,
llama.cpp or Python model code in the loop, measured on the fixed 16-pair retrieval set of test_embeddings_real.py:
  1. Each model reaches recall@1 >= 0.75 with its query / passage prompts (nomic task prefixes added by the runtime;
     plain BERT gets the raw text).
  2. Vectors are deterministic, L2-normalised and of the model width (768 nomic, 384 MiniLM); the response names
     mean pooling.
  3. `/api/embed` returns the same vector as `/v1/embeddings`; a text that already carries a nomic prefix is not
     prefixed twice.
  4. Chat on an encoder is refused by name; an over-long input is cut to the position table (512 tokens for MiniLM,
     counted in `usage.prompt_tokens`) and still embeds.
Inputs: $NEXUS_ENCODER_MODELS (colon-separated GGUF paths), $NEXUS_BIN_DIR.
Security: loopback only (NIST SC-7); runs only repo-built binaries; models are hard-linked into a temporary models
          folder (the server refuses symlinks); no secrets; texts are fixed strings.
Run: python3 -I tests/real/runtime/test_encoder_embeddings_real.py
"""
import json
import math
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import absent, exe, need_binaries  # noqa: E402
from test_embeddings_real import PAIRS, free_port, post, recall_at_1  # noqa: E402

MODELS = [Path(p) for p in os.environ.get("NEXUS_ENCODER_MODELS", "").split(":") if p]
WIDTH = {"nomic": 768, "minilm": 384}


class EncoderEmbeddingsReal(unittest.TestCase):
    results = {}

    @classmethod
    def setUpClass(cls):
        need_binaries("nexus-runtime")
        if not MODELS or not all(p.is_file() for p in MODELS):
            raise absent("NEXUS_ENCODER_MODELS must name existing GGUF files")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-encoder-")
        models = Path(cls.tmp.name) / "models"
        models.mkdir()
        cls.names = []
        for p in MODELS:
            try:
                os.link(p, models / p.name)
            except OSError:
                raise absent("models must be on the same file system as the temp dir (hard link failed)")
            cls.names.append(p.stem)
        cls.port = free_port()
        cls.log = open(Path(cls.tmp.name) / "server.log", "w")
        cls.proc = subprocess.Popen(
            [str(exe("nexus-runtime")), "serve", "--models-dir", str(models), "--port", str(cls.port)],
            stdout=cls.log, stderr=subprocess.STDOUT)
        import http.client
        for _ in range(300):
            try:
                c = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=2)
                c.request("GET", "/health")
                if c.getresponse().status == 200:
                    break
            except OSError:
                time.sleep(0.2)
        else:
            cls.proc.kill()
            raise RuntimeError("server did not start")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=30)
        cls.log.close()
        print("RESULTS " + json.dumps(cls.results, indent=1), flush=True)

    def embed(self, model, texts, variant="passage"):
        st, r = post(self.port, "/v1/embeddings", {"model": model, "input": texts, "prompt_variant": variant})
        self.assertEqual(st, 200, r)
        return [d["embedding"] for d in r["data"]], r

    def width(self, model):
        return next(w for k, w in WIDTH.items() if k in model.lower())

    def test_1_retrieval(self):
        for m in self.names:
            t0 = time.time()
            qv, r = self.embed(m, [q for q, _ in PAIRS], "query")
            pv, _ = self.embed(m, [p for _, p in PAIRS], "passage")
            r1, mrr = recall_at_1(qv, pv)
            self.results[m] = {"recall@1": r1, "mrr": round(mrr, 4), "seconds": round(time.time() - t0, 1),
                               "space": r.get("nexus_embedding_space")}
            self.assertEqual(len(qv[0]), self.width(m))
            self.assertEqual(r["nexus_embedding_space"]["pooling"], "mean")
            self.assertGreaterEqual(r1, 0.75, m)

    def test_2_normalised_and_deterministic(self):
        for m in self.names:
            a, _ = self.embed(m, ["Determinism check sentence."])
            b, _ = self.embed(m, ["Determinism check sentence."])
            self.assertEqual(a, b)
            self.assertAlmostEqual(math.sqrt(sum(x * x for x in a[0])), 1.0, places=4)

    def test_3_ollama_route_and_prefix(self):
        for m in self.names:
            st, r = post(self.port, "/api/embed", {"model": m, "input": ["Same path check."]})
            self.assertEqual(st, 200, r)
            v, _ = self.embed(m, ["Same path check."])
            self.assertLess(max(abs(x - y) for x, y in zip(r["embeddings"][0], v[0])), 1e-6)
            if "nomic" in m.lower():
                # An already-prefixed text is used as it is: same vector as the runtime-prefixed raw text.
                pre, _ = self.embed(m, ["search_query: Why is the sky blue?"], "query")
                raw, _ = self.embed(m, ["Why is the sky blue?"], "query")
                self.assertLess(max(abs(x - y) for x, y in zip(pre[0], raw[0])), 1e-6)

    def test_4_refusals_and_truncation(self):
        for m in self.names:
            st, r = post(self.port, "/v1/chat/completions",
                         {"model": m, "messages": [{"role": "user", "content": "hi"}], "max_tokens": 4})
            self.assertEqual(st, 400, r)
            self.assertIn("embedding model", json.dumps(r))
        # MiniLM has 512 learned positions: a longer text is cut to fit and still embeds.
        for m in self.names:
            if "minilm" in m.lower():
                v, r = self.embed(m, ["word " * 2000])
                self.assertEqual(len(v[0]), 384)
                self.assertEqual(r["usage"]["prompt_tokens"], 512)
                self.results[m + " long input"] = {k: r.get(k) for k in r if k not in ("data",)}


if __name__ == "__main__":
    unittest.main(verbosity=2)
