from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import math
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("native_benchmark", ROOT / "scripts" / "benchmark-native.py")
assert spec and spec.loader
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)


def measurement(rate: float = 10, count: int = 4, reason: str = "length") -> dict:
    return {"tokens_per_sec": rate, "generated_tokens": count, "finish_reason": reason,
            "ttft_ms": 10, "total_ms": count * 1000 / rate,
            "execution_backend": "cpu", "tier_plan_is_advisory": True}


class NativeBenchmarkTests(unittest.TestCase):
    def test_summary_uses_median_and_does_not_treat_short_generation_as_target_success(self) -> None:
        good = [{"status": "ok", "measurement": measurement(r)} for r in (10, 20, 30)]
        result = benchmark.summarize(good, 19, 4, 3)
        self.assertEqual(result["median_tokens_per_second"], 20)
        self.assertEqual(result["target_status"], "met_for_tested_workload")
        self.assertEqual(benchmark.summarize(good, 21, 4, 3)["target_status"], "not_met_in_tested_workload")
        good[2]["measurement"] = measurement(100, 1, "stop")
        self.assertEqual(benchmark.summarize(good, 1, 4, 3)["target_status"], "insufficient_evidence")

    def test_variant_selection_requires_matching_source_and_exact_tokens(self) -> None:
        def candidate(path: str, rate: float) -> dict:
            result = dict(measurement(rate), source_digest="sha256:" + "a" * 64,
                          family="llama", architecture_kind="DenseTransformer", prompt_tokens=2,
                          prompt_token_ids=[1, 2], generated_token_ids=[3, 4, 5, 6])
            return {"path": path, "trials": [{"status": "ok", "measurement": copy.deepcopy(result)} for _ in range(2)],
                    "summary": {"successful_full_length_trials": 2, "median_tokens_per_second": rate}}
        base = candidate("base.nexus", 10)
        fast = candidate("fast.nexus", 20)
        wrong = candidate("wrong.nexus", 90)
        wrong["trials"][0]["measurement"]["generated_token_ids"][2] = 99
        result = benchmark.recommend_variant([base, fast, wrong], 2, 15)
        self.assertEqual(result["path"], "fast.nexus")
        self.assertEqual(result["target_status"], "met_for_tested_workload")
        self.assertEqual(result["eligible_model_indices"], [0, 1])
        self.assertEqual(result["excluded"][0]["model_index"], 2)
        self.assertEqual(benchmark.recommend_variant([base, fast], 2, 30)["target_status"], "not_met_in_tested_workload")
        fast["trials"][0]["measurement"]["prompt_token_ids"] = [1, 3]
        self.assertEqual(benchmark.recommend_variant([base, fast], 2, 15)["status"], "insufficient_evidence")
        base["trials"][0]["measurement"]["source_digest"] = None
        self.assertEqual(benchmark.recommend_variant([base, wrong], 2, 15)["status"], "insufficient_evidence")

    def test_trial_checks_backend_and_throughput_consistency(self) -> None:
        value = measurement()
        with mock.patch.object(benchmark.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=json.dumps(value), stderr="")) as run:
            self.assertEqual(benchmark.run_trial(Path("runtime"), Path("model"), "hello", 4, 42, 10)["status"], "ok")
            self.assertIn("--json", run.call_args.args[0])
        for alteration in ({"execution_backend": "gpu"}, {"tier_plan_is_advisory": False}, {"tokens_per_sec": 100}, {"generated_tokens": 0, "tokens_per_sec": math.nan}):
            broken = dict(value, **alteration)
            with mock.patch.object(benchmark.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=json.dumps(broken), stderr="")):
                self.assertEqual(benchmark.run_trial(Path("runtime"), Path("model"), "hello", 4, 42, 10)["status"], "error")
        with mock.patch.object(benchmark.subprocess, "run", side_effect=subprocess.TimeoutExpired("runtime", 1)):
            self.assertEqual(benchmark.run_trial(Path("runtime"), Path("model"), "hello", 4, 42, 1)["status"], "timeout")

    def test_main_saves_repeated_measurements_and_partial_failures(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, first, second, output = (root / name for name in ("runtime", "a.nexus", "b.nexus", "report.json"))
            for path in (runtime, first, second):
                path.write_bytes(b"fixture")
            argv = ["benchmark", "--runtime", str(runtime), "--model", str(first), "--model", str(second), "--output", str(output), "--prompt", "test", "--tokens", "4", "--warmups", "1", "--repetitions", "2", "--target-tps", "8"]
            responses = [{"status": "ok", "measurement": measurement(10)}, {"status": "ok", "measurement": measurement(9)},
                         {"status": "ok", "measurement": measurement(11)}, {"status": "error", "error": "unsupported model"}]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(benchmark, "run_trial", side_effect=responses), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(benchmark.main(), 1)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "incomplete")
            self.assertEqual(report["models"][0]["summary"]["target_status"], "met_for_tested_workload")
            self.assertEqual(report["models"][1]["summary"]["target_status"], "insufficient_evidence")
            self.assertIsNone(report["models"][0]["sha256"])
            self.assertEqual(first.read_bytes(), b"fixture")

    def test_interruption_saves_partial_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, model, output = root / "runtime", root / "model", root / "report.json"
            runtime.write_bytes(b"fixture")
            model.write_bytes(b"fixture")
            argv = ["benchmark", "--runtime", str(runtime), "--model", str(model), "--output", str(output), "--prompt", "test", "--warmups", "0"]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(benchmark, "run_trial", side_effect=KeyboardInterrupt), contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(benchmark.main(), 130)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "interrupted")
            self.assertEqual(report["models"][0]["trials"], [])

    @unittest.skipIf(sys.platform == "win32", "fixture uses a Unix shebang")
    def test_cli_executes_fixture_subprocess_and_writes_real_json_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, model, output = root / "fake-runtime", root / "model.nexus", root / "report.json"
            runtime.write_text('#!/usr/bin/env python3\nimport json\nprint(json.dumps(' + repr(measurement()) + '))\n', encoding="utf-8")
            runtime.chmod(0o755)
            model.write_bytes(b"synthetic")
            proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "benchmark-native.py"), "--runtime", str(runtime),
                                   "--model", str(model), "--output", str(output), "--prompt", "hello", "--tokens", "4",
                                   "--warmups", "1", "--repetitions", "2", "--target-tps", "11"],
                                  capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "completed")
            self.assertEqual(report["models"][0]["summary"]["target_status"], "not_met_in_tested_workload")
            self.assertEqual(len(report["models"][0]["trials"]), 2)

    def test_prevents_output_or_temp_path_overwriting_model(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, model = root / "runtime", root / "model.tmp"
            runtime.write_bytes(b"fixture")
            model.write_bytes(b"model")
            for output in (model, root / "model"):
                argv = ["benchmark", "--runtime", str(runtime), "--model", str(model), "--output", str(output), "--prompt", "test"]
                with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        benchmark.main()
                self.assertEqual(model.read_bytes(), b"model")

    def test_rejects_invalid_target(self) -> None:
        for value in ("0", "-1", "nan", "inf"):
            with self.assertRaises(Exception):
                benchmark.positive_float(value)


if __name__ == "__main__":
    unittest.main()
