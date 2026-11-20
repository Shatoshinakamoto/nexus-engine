from __future__ import annotations

import importlib.util
import json
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("gpu_kernel_validation", ROOT / "scripts" / "gpu-kernel-validation.py")
assert spec and spec.loader
gpu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gpu)


class GpuKernelValidationTests(unittest.TestCase):
    def trial(self, status: str, adapter_statuses: list[str], code: int) -> dict:
        payload = {"schema_version": 2, "status": status, "adapters": [{"status": s, "max_abs_error": 0.0, "q8_max_abs_error": 0.0} for s in adapter_statuses]}
        result = SimpleNamespace(returncode=code, stdout=json.dumps(payload), stderr="")
        with mock.patch.object(gpu.subprocess, "run", return_value=result):
            return gpu.run(Path("runtime"), 10)

    def test_pass_requires_gpu_pass_no_failures_and_success_exit(self) -> None:
        self.assertEqual(self.trial("passed", ["passed", "passed"], 0)["status"], "passed")
        self.assertEqual(self.trial("passed", [], 0)["status"], "failed")
        self.assertEqual(self.trial("passed", ["passed", "failed"], 0)["status"], "failed")
        self.assertEqual(self.trial("passed", ["passed"], 1)["status"], "failed")

    def test_no_hardware_is_blocked_not_passed(self) -> None:
        self.assertEqual(self.trial("no_hardware_compute_tested", ["skipped_software_or_unknown"], 1)["status"], "blocked")
        self.assertEqual(self.trial("no_hardware_compute_tested", ["passed"], 1)["status"], "failed")

    def test_old_or_missing_q8_evidence_cannot_pass(self) -> None:
        for payload in (
            {"schema_version": 1, "status": "passed", "adapters": [{"status": "passed", "max_abs_error": 0}]},
            {"schema_version": 2, "status": "passed", "adapters": [{"status": "passed", "max_abs_error": 0}]},
        ):
            with mock.patch.object(gpu.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")):
                self.assertEqual(gpu.run(Path("runtime"), 10)["status"], "failed")

    def test_timeout_and_bad_json_are_failures(self) -> None:
        with mock.patch.object(gpu.subprocess, "run", side_effect=subprocess.TimeoutExpired("runtime", 1)):
            self.assertEqual(gpu.run(Path("runtime"), 1)["status"], "failed")
        with mock.patch.object(gpu.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="bad", stderr="")):
            self.assertEqual(gpu.run(Path("runtime"), 1)["status"], "failed")


if __name__ == "__main__":
    unittest.main()
