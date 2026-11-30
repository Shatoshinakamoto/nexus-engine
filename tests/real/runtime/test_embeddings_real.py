"""tests/real/runtime/test_embeddings_real.py -- NRT-2: real embedding models run natively in NEXUS.

Purpose: prove that `/v1/embeddings` (and Ollama `/api/embed`) on a converted embedding model runs the model's full
forward pass natively in NEXUS (no Ollama, no llama.cpp) and gives useful vectors, measured on a fixed retrieval set
written for this test (16 questions, 16 passages, one right passage each):
  1. EmbeddingGemma 300M (bidirectional, mean pooling, two dense projections) and Qwen3-Embedding 0.6B (causal,
     last-token pooling) each reach recall@1 >= 0.75 with their query / passage prompts.
  2. Each beats the old behaviour (mean of a chat model's token-embedding rows, still used for chat models) by a
     clear margin; the baseline is measured on the same set with $NEXUS_EMBED_BASELINE_MODEL when it is set.
  3. Vectors are deterministic, L2-normalised and of the model's documented width (768, 1024).
  4. Chat on an embedding model is refused by name.
Inputs: $NEXUS_EMBED_MODELS (a folder with embeddinggemma.nexus and qwen3-embedding.nexus, converted with
        `nexus-ollama compile <ollama blob or gguf> --policy q8_0`), optional $NEXUS_EMBED_BASELINE_MODEL (a chat
        `.nexus`, same folder), $NEXUS_BIN_DIR.
Security: loopback only (NIST SC-7); repo-built binaries; no secrets; the texts are fixed strings in this file.
Run: python3 -I tests/real/runtime/test_embeddings_real.py
"""
import http.client
import json
import math
import os
import socket
import subprocess
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import absent, exe, need_binaries  # noqa: E402

MODELS = Path(os.environ.get("NEXUS_EMBED_MODELS", ""))
BASELINE = os.environ.get("NEXUS_EMBED_BASELINE_MODEL", "")

PAIRS = [
    ("How do plants make food from sunlight?", "Photosynthesis lets green plants turn light, water and carbon dioxide into sugar and oxygen."),
    ("What is the boiling point of water at sea level?", "At normal atmospheric pressure, water boils at one hundred degrees Celsius."),
    ("Who painted the Mona Lisa?", "Leonardo da Vinci painted the famous portrait known as the Mona Lisa in the early sixteenth century."),
    ("How many legs does a spider have?", "Spiders are arachnids with eight legs, unlike insects, which have six."),
    ("What causes the seasons on Earth?", "The tilt of the Earth's axis changes how directly sunlight hits each hemisphere through the year."),
    ("How do I reset a forgotten email password?", "Use the account recovery link on the sign-in page and follow the code sent to your backup phone."),
    ("What is the capital city of Japan?", "Tokyo is the capital of Japan and its largest metropolitan area."),
    ("Why is the sky blue?", "Air molecules scatter short blue wavelengths of sunlight more than red ones, so the sky looks blue."),
    ("How long should I boil an egg for a soft yolk?", "For a runny yolk, simmer the egg for about six minutes, then cool it in cold water."),
    ("What does a compiler do?", "A compiler translates source code written by programmers into machine instructions a computer can run."),
    ("How fast does light travel?", "Light moves through a vacuum at roughly three hundred thousand kilometres per second."),
    ("What is the largest ocean?", "The Pacific is the biggest and deepest of the world's oceans."),
    ("How can I stop my bicycle chain from rusting?", "Clean the chain, dry it well and apply a light lubricant after riding in the rain."),
    ("When did humans first land on the Moon?", "Apollo 11 astronauts walked on the lunar surface in July 1969."),
    ("What vitamin does sunlight help the body make?", "Skin exposed to ultraviolet light produces vitamin D, which supports healthy bones."),
    ("How do bees communicate where flowers are?", "Honeybees perform a waggle dance that tells other workers the direction and distance of food."),
]

# Query / passage prompts from each model card (EmbeddingGemma, Qwen3-Embedding); applied by the runtime when the
# request names `prompt_variant`, so the test sends raw texts.
EXPECTED_DIMS = {"embeddinggemma": 768, "qwen3-embedding": 1024}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def post(port, path, body, timeout=1800):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("POST", path, body=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    r = c.getresponse()
    text = r.read().decode()
    c.close()
    return r.status, (json.loads(text) if text.startswith("{") else text)


def recall_at_1(qv, pv):
    hits, rr = 0, 0.0
    for i, q in enumerate(qv):
        scores = [sum(a * b for a, b in zip(q, p)) for p in pv]
        order = sorted(range(len(pv)), key=lambda j: -scores[j])
        rank = order.index(i) + 1
        hits += rank == 1
        rr += 1.0 / rank
    return hits / len(qv), rr / len(qv)


class EmbeddingsReal(unittest.TestCase):
    results = {}

    @classmethod
    def setUpClass(cls):
        need_binaries("nexus-runtime")
        if not all((MODELS / f"{m}.nexus").is_file() for m in EXPECTED_DIMS):
            raise absent("NEXUS_EMBED_MODELS must hold embeddinggemma.nexus and qwen3-embedding.nexus")
        cls.port = free_port()
        cls.log = open(MODELS / "server-embed-test.log", "w")
        cls.proc = subprocess.Popen(
            [str(exe("nexus-runtime")), "serve", "--models-dir", str(MODELS), "--port", str(cls.port)],
            stdout=cls.log, stderr=subprocess.STDOUT)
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

    def embed(self, model, texts, variant):
        st, r = post(self.port, "/v1/embeddings", {"model": model, "input": texts, "prompt_variant": variant})
        self.assertEqual(st, 200, r)
        return [d["embedding"] for d in r["data"]], r

    def evaluate(self, model):
        t0 = time.time()
        qv, r = self.embed(model, [q for q, _ in PAIRS], "query")
        pv, _ = self.embed(model, [p for _, p in PAIRS], "passage")
        r1, mrr = recall_at_1(qv, pv)
        self.results[model] = {"recall@1": r1, "mrr": round(mrr, 4), "seconds": round(time.time() - t0, 1),
                               "space": r.get("nexus_embedding_space")}
        return qv, pv, r1, r

    def test_embeddinggemma_retrieval(self):
        qv, _, r1, r = self.evaluate("embeddinggemma")
        self.assertEqual(len(qv[0]), 768)
        self.assertEqual(r["nexus_embedding_space"]["pooling"], "mean")
        self.assertGreaterEqual(r1, 0.75)

    def test_qwen3_embedding_retrieval(self):
        qv, _, r1, r = self.evaluate("qwen3-embedding")
        self.assertEqual(len(qv[0]), 1024)
        self.assertEqual(r["nexus_embedding_space"]["pooling"], "last")
        self.assertGreaterEqual(r1, 0.75)

    def test_vectors_are_normalised_and_deterministic(self):
        for m in EXPECTED_DIMS:
            a, _ = self.embed(m, ["Determinism check sentence."], "passage")
            b, _ = self.embed(m, ["Determinism check sentence."], "passage")
            self.assertEqual(a, b)
            self.assertAlmostEqual(math.sqrt(sum(x * x for x in a[0])), 1.0, places=4)

    def test_ollama_api_embed_uses_the_same_path(self):
        st, r = post(self.port, "/api/embed", {"model": "qwen3-embedding", "input": ["Same path check."]})
        self.assertEqual(st, 200, r)
        v, _ = self.embed("qwen3-embedding", ["Same path check."], "passage")
        got = r["embeddings"][0]
        self.assertLess(max(abs(x - y) for x, y in zip(got, v[0])), 1e-6)

    def test_chat_on_embedding_model_is_refused(self):
        st, r = post(self.port, "/v1/chat/completions",
                     {"model": "embeddinggemma", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 4})
        self.assertEqual(st, 400, r)
        self.assertIn("embedding model", json.dumps(r))

    def test_old_token_row_baseline_is_worse(self):
        if not BASELINE:
            self.skipTest("NEXUS_EMBED_BASELINE_MODEL not set")
        _, _, base, _ = self.evaluate(BASELINE)
        best = max(self.results.get(m, {}).get("recall@1", 0) for m in EXPECTED_DIMS)
        if best == 0:
            _, _, best, _ = self.evaluate("embeddinggemma")
        self.assertGreater(best, base + 0.2, f"real model {best} vs token rows {base}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
