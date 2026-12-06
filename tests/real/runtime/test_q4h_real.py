"""tests/real/runtime/test_q4h_real.py -- Q4_0H (Hadamard-64 before 4-bit) vs plain Q4_0 on real checkpoints.

Purpose: L1 real-file test for the opt-in converter policy `q4_0-hadamard` (arena lab L6). Each real model
(Qwen2.5-0.5B-Instruct, SmolLM2-135M-Instruct) is compiled three ways: `f16` (reference), `q4_0` and
`q4_0-hadamard`. The engine's own perplexity on three repository text files (first 512 tokens each) is measured
with the `quant_ppl` example.
Gates fixed before the run (from the lab: perplexity 37.5->34.7, 4.76->4.43, 5.49->4.81):
  - Q4_0H perplexity is lower than Q4_0 on the mean over the texts, for every model;
  - Q4_0H file size is within 1% of Q4_0 (same 4-bit blocks; only the rotation differs).
Speed (ms per token) is reported, not gated.
Inputs: $NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models), $NEXUS_BIN_DIR (default target/release),
release example binary target/release/examples/quant_ppl.
Security: runs only repo-built binaries on local models; scratch in a temp dir; no network; texts are repo files.
Run: cargo build --release -p nexus-runtime -p nexus-ollama --bin nexus-ollama --example quant_ppl &&
     python3 -I tests/real/runtime/test_q4h_real.py
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import MODELS, ROOT, absent, exe  # noqa: E402

TEXTS = [ROOT / "docs/features/serving-runtime.md", ROOT / "README.md", ROOT / "docs/features/weightpack.md"]
MAX_TOKENS = 512
POLICIES = ["f16", "q4_0", "q4_0-hadamard"]
PPL = ROOT / "target/release/examples/quant_ppl"
_scratch = tempfile.TemporaryDirectory(prefix="nexus-q4h-")


def compile_model(mid: str, policy: str) -> Path:
    out = Path(_scratch.name) / f"{mid}-{policy}.nexus"
    subprocess.run([str(exe("nexus-ollama")), "compile", str(MODELS / mid), "--output", str(out), "--policy", policy],
                   check=True, capture_output=True, timeout=1800)
    return out


def perplexities(model: Path) -> list:
    r = subprocess.run([str(PPL), str(model), str(MAX_TOKENS), *map(str, TEXTS)],
                       check=True, capture_output=True, text=True, timeout=3600)
    return [json.loads(line) for line in r.stdout.splitlines() if line.startswith("{")]


def make_case(mid: str):
    class Case(unittest.TestCase):
        @classmethod
        def setUpClass(cls):
            if not exe("nexus-ollama").exists() or not PPL.exists():
                raise absent("release binaries missing (see Run: in the module docstring)")
            if not (MODELS / mid).is_dir():
                raise absent(f"model {mid} not fetched (scripts/real/fetch_models.py)")
            cls.res = {}
            for policy in POLICIES:
                path = compile_model(mid, policy)
                rows = perplexities(path)
                cls.res[policy] = {"bytes": path.stat().st_size, "rows": rows,
                                   "mean_ppl": sum(r["ppl"] for r in rows) / len(rows),
                                   "ms_per_token": sum(r["ms_per_token"] for r in rows) / len(rows)}
                path.unlink()
                print(json.dumps({"model": mid, "policy": policy, **cls.res[policy]}), flush=True)

        def test_hadamard_lowers_perplexity(self):
            self.assertLess(self.res["q4_0-hadamard"]["mean_ppl"], self.res["q4_0"]["mean_ppl"])

        def test_same_size(self):
            a, b = self.res["q4_0"]["bytes"], self.res["q4_0-hadamard"]["bytes"]
            self.assertLessEqual(abs(a - b), 0.01 * a)

    Case.__name__ = f"Q4H_{mid.replace('-', '_').replace('.', '_')}"
    return Case


for _mid in ("qwen2.5-0.5b-instruct", "smollm2-135m-instruct"):
    globals()[f"Q4H_{_mid.replace('-', '_').replace('.', '_')}"] = make_case(_mid)

if __name__ == "__main__":
    unittest.main(verbosity=2)
