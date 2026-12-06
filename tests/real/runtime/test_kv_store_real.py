"""tests/real/runtime/test_kv_store_real.py -- AR-21 / RTM-8: compressed KV pages on real checkpoints.

Purpose: L1 real-file test for the opt-in KV page formats (`NEXUS_KV_DTYPE=f16|int8c`, crate::kv_store). For each
real model (Qwen2.5-0.5B-Instruct, SmolLM2-135M-Instruct; compiled with the F16 policy) and a fixed prompt set
(the four greedy-reference prompts plus two long prompts read from files in this repository), run greedy decoding
with f32 (exact default), f16 and int8c KV and compare:
  - tokens: common-prefix length of each format's greedy tokens with the f32 tokens;
  - memory: `kv_cache_bytes` reported by `nexus-runtime run --json`;
  - speed: `tokens_per_sec` (informational, not gated; the machine may be shared).
Gates fixed before the run (from the arena ideas lab, docs/research/arena-ideas-catalog.md L5):
  f16: mean common prefix >= 90% of generated tokens; int8c: >= 50%; f16 KV bytes <= 55% of f32 on long prompts;
  int8c KV bytes <= 35% of f32 on long prompts.
Results are printed as JSON lines for the HistoryTest archive.
Inputs: $NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models), $NEXUS_BIN_DIR (default target/release).
Security: runs only repo-built binaries on local models; scratch in a temp dir; no network; prompts are repo files.
Run: python3 -I tests/real/runtime/test_kv_store_real.py
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import MODELS, ROOT, absent, exe  # noqa: E402

REF = json.loads((Path(__file__).parent / "fixtures/greedy_reference.json").read_text())
NEW_TOKENS = 48
LONG_PROMPTS = [
    (ROOT / "docs/features/serving-runtime.md").read_text(encoding="utf-8")[:4000],
    (ROOT / "crates/nexus-weightpack/src/rans.rs").read_text(encoding="utf-8")[:4000],
]
_scratch = tempfile.TemporaryDirectory(prefix="nexus-kvstore-")


def compile_model(mid: str) -> Path:
    out = Path(_scratch.name) / f"{mid}.nexus"
    if not out.exists():
        subprocess.run([str(exe("nexus-ollama")), "compile", str(MODELS / mid), "--output", str(out), "--policy", "f16"],
                       check=True, capture_output=True, timeout=900)
    return out


def run(nexus: Path, prompt: str, store: str) -> dict:
    env = dict(os.environ, NEXUS_KV_DTYPE=store)
    cmd = [str(exe("nexus-runtime")), "run", str(nexus), "--prompt", prompt, "--max-tokens", str(NEW_TOKENS),
           "--temp", "0", "--json"]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=1800, check=True, env=env)
    return json.loads(r.stdout)


def common_prefix(a, b) -> int:
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return n


def make_case(mid: str):
    class Case(unittest.TestCase):
        @classmethod
        def setUpClass(cls):
            if not exe("nexus-runtime").exists() or not exe("nexus-ollama").exists():
                raise absent("release binaries missing; run cargo build --release -p nexus-runtime -p nexus-ollama")
            if not (MODELS / mid).is_dir():
                raise absent(f"model {mid} not fetched (scripts/real/fetch_models.py)")
            cls.nexus = compile_model(mid)
            prompts = [p["prompt"] for p in REF["models"][mid]["prompts"]] + LONG_PROMPTS
            cls.rows = []
            for i, p in enumerate(prompts):
                base = run(cls.nexus, p, "f32")
                for store in ("f16", "int8c"):
                    got = run(cls.nexus, p, store)
                    row = {
                        "model": mid, "prompt": i, "long": i >= len(prompts) - len(LONG_PROMPTS), "store": store,
                        "prompt_tokens": base["prompt_tokens"],
                        "common_prefix": common_prefix(base["token_ids"], got["token_ids"]),
                        "generated": len(base["token_ids"]),
                        "kv_bytes_f32": base["kv_cache_bytes"], "kv_bytes": got["kv_cache_bytes"],
                        "tok_s_f32": round(base["tokens_per_sec"], 2), "tok_s": round(got["tokens_per_sec"], 2),
                    }
                    print(json.dumps(row), flush=True)
                    cls.rows.append(row)

        def _mean_prefix(self, store):
            rows = [r for r in self.rows if r["store"] == store]
            return sum(r["common_prefix"] for r in rows) / sum(r["generated"] for r in rows)

        def test_f16_keeps_greedy_tokens(self):
            self.assertGreaterEqual(self._mean_prefix("f16"), 0.90)

        def test_int8c_mostly_keeps_greedy_tokens(self):
            self.assertGreaterEqual(self._mean_prefix("int8c"), 0.50)

        def test_long_prompt_memory(self):
            for r in self.rows:
                if not r["long"]:
                    continue
                limit = 0.55 if r["store"] == "f16" else 0.35
                self.assertLessEqual(r["kv_bytes"], limit * r["kv_bytes_f32"], r)

    Case.__name__ = f"KvStore_{mid.replace('.', '_').replace('-', '_')}"
    return Case


for _mid in ("qwen2.5-0.5b-instruct", "smollm2-135m-instruct"):
    globals()[f"KvStore_{_mid.replace('.', '_').replace('-', '_')}"] = make_case(_mid)

if __name__ == "__main__":
    unittest.main(verbosity=2)
