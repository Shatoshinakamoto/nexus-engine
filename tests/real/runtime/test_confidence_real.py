"""tests/real/runtime/test_confidence_real.py -- L9 escalation signal measured on the real engine.

Purpose: before routers rely on `GenerationResult::confidence`, check that the engine's own top-1 probability
flags wrong next tokens as well as the arena lab found (AUROC 0.86-0.89 with a numpy reference forward).
Each model (Qwen2.5-0.5B-Instruct, SmolLM2-135M-Instruct, compiled f16) is run teacher-forced over three
repository text files (512 tokens each) with the `confidence_auroc` example.
Gate fixed before the run: pooled AUROC >= 0.80 for every model. Also checks `nexus-runtime run --json` now
carries a `confidence` object with 0 < mean_top1 <= 1.
Inputs: $NEXUS_REAL_MODELS, $NEXUS_BIN_DIR; binaries target/release/{nexus-ollama,nexus-runtime} and
target/release/examples/confidence_auroc.
Security: repo-built binaries on local models only; scratch temp dir; no network.
Run: cargo build --release -p nexus-runtime -p nexus-ollama --bins --example confidence_auroc &&
     python3 -I tests/real/runtime/test_confidence_real.py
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
TOOL = ROOT / "target/release/examples/confidence_auroc"
_scratch = tempfile.TemporaryDirectory(prefix="nexus-conf-")


def make_case(mid: str):
    class Case(unittest.TestCase):
        @classmethod
        def setUpClass(cls):
            if not exe("nexus-runtime").exists() or not TOOL.exists():
                raise absent("release binaries missing (see Run: in the module docstring)")
            if not (MODELS / mid).is_dir():
                raise absent(f"model {mid} not fetched (scripts/real/fetch_models.py)")
            cls.nexus = Path(_scratch.name) / f"{mid}.nexus"
            subprocess.run([str(exe("nexus-ollama")), "compile", str(MODELS / mid), "--output", str(cls.nexus),
                            "--policy", "f16"], check=True, capture_output=True, timeout=1800)
            r = subprocess.run([str(TOOL), str(cls.nexus), "512", *map(str, TEXTS)], check=True,
                               capture_output=True, text=True, timeout=3600)
            cls.rows = [json.loads(x) for x in r.stdout.splitlines() if x.startswith("{")]
            for row in cls.rows:
                print(json.dumps({"model": mid, **row}), flush=True)
            g = subprocess.run([str(exe("nexus-runtime")), "run", str(cls.nexus), "--prompt", "The capital of France is",
                                "--max-tokens", "16", "--temp", "0", "--json"], check=True, capture_output=True,
                               text=True, timeout=600)
            cls.gen = json.loads(g.stdout)
            print(json.dumps({"model": mid, "run_confidence": cls.gen.get("confidence")}), flush=True)

        def test_auroc_at_least_0_80(self):
            pooled = [r for r in self.rows if r["file"] == "ALL"][0]
            self.assertGreaterEqual(pooled["auroc_low_top1"], 0.80)

        def test_run_json_reports_confidence(self):
            c = self.gen.get("confidence")
            self.assertIsNotNone(c)
            self.assertGreater(c["steps"], 0)
            self.assertTrue(0.0 < c["mean_top1"] <= 1.0)

    Case.__name__ = f"Conf_{mid.replace('-', '_').replace('.', '_')}"
    return Case


for _mid in ("qwen2.5-0.5b-instruct", "smollm2-135m-instruct"):
    globals()[f"Conf_{_mid.replace('-', '_').replace('.', '_')}"] = make_case(_mid)

if __name__ == "__main__":
    unittest.main(verbosity=2)
