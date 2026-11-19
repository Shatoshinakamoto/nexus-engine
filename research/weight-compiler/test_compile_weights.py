#!/usr/bin/env python3
"""Small integration tests for the Track 2 weight-compiler CLI.
Security: Exercises compiler input validation (CWE-20).

Run after installing research/weight-compiler/requirements.txt:
  python research/weight-compiler/test_compile_weights.py
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np
from safetensors.numpy import save_file

COMPILER = Path(__file__).with_name("compile_weights.py")


class CompileWeightsCliTests(unittest.TestCase):
    def test_json_input_writes_finite_manifest_and_optional_reports(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexus-weight-compiler-") as temp:
            root = Path(temp)
            source = root / "weights.json"
            output = root / "compiled"
            source.write_text(json.dumps({
                "tensors": {"layer.weight": [[1.0, -1.0], [0.0, 0.5]]},
            }), encoding="utf-8")

            completed = subprocess.run(
                [sys.executable, str(COMPILER), "--input", str(source), "--output", str(output),
                 "--calibrate", "--profile-sparsity"],
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            report = json.loads((output / "compilation_report.json").read_text(encoding="utf-8"))
            manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(report, manifest)
            self.assertEqual(report["num_tensors"], 1)
            self.assertEqual(report["tensors"]["layer.weight"]["shape"], [2, 2])
            self.assertIn("svd_analysis", report["tensors"]["layer.weight"])
            self.assertEqual(
                set(report["domains"]),
                {"coding", "math", "tool_routing", "summarization"},
            )

    def test_safetensors_input_compiles_without_calibration(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexus-safetensors-") as temp:
            root = Path(temp)
            source = root / "weights.safetensors"
            output = root / "compiled"
            save_file({"projection": np.asarray([[0.5, -0.5, 0.0]], dtype=np.float32)}, str(source))

            completed = subprocess.run(
                [sys.executable, str(COMPILER), "--input", str(source), "--output", str(output)],
                check=False, capture_output=True, text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            report = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(report["tensors"]["projection"]["shape"], [1, 3])
            self.assertFalse(report["calibration_enabled"])

    def test_non_finite_json_weights_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexus-invalid-weights-") as temp:
            root = Path(temp)
            source = root / "invalid.json"
            source.write_text('{"weights": [[NaN, 1.0]]}', encoding="utf-8")

            completed = subprocess.run(
                [sys.executable, str(COMPILER), "--input", str(source), "--output", str(root / "out")],
                check=False, capture_output=True, text=True,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("contains NaN", completed.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
