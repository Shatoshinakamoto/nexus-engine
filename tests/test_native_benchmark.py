from __future__ import annotations

import contextlib
import concurrent.futures
import copy
import importlib.util
import io
import json
import math
import os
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
            return {"path": path, "integrity_status": "metadata_unchanged",
                    "trials": [{"status": "ok", "measurement": copy.deepcopy(result)} for _ in range(2)],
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
        fast["integrity_status"] = "changed_or_unavailable"
        self.assertEqual(benchmark.recommend_variant([base, fast], 2, 30)["status"], "insufficient_evidence")
        fast["integrity_status"] = "metadata_unchanged"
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
            def trial(_runtime, model, *_args):
                if model == second:
                    return {"status": "error", "error": "unsupported model"}
                return {"status": "ok", "measurement": measurement(10)}
            with mock.patch.object(sys, "argv", argv), mock.patch.object(benchmark, "run_trial", side_effect=trial), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(benchmark.main(), 1)
            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "incomplete")
            self.assertEqual(report["models"][0]["summary"]["target_status"], "met_for_tested_workload")
            self.assertEqual(report["models"][1]["summary"]["target_status"], "insufficient_evidence")
            self.assertIsNone(report["models"][0]["sha256"])
            self.assertEqual(first.read_bytes(), b"fixture")

    def test_rotates_model_order_and_records_global_sequence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, output = root / 'runtime', root / 'report.json'
            runtime.write_bytes(b'fixture')
            models = [root / f'{name}.nexus' for name in ('a', 'b', 'c')]
            for model in models:
                model.write_bytes(b'fixture')
            argv = ['benchmark', '--runtime', str(runtime), '--output', str(output), '--prompt', 'test',
                    '--tokens', '4', '--warmups', '2', '--repetitions', '3']
            for model in models:
                argv.extend(['--model', str(model)])
            order = []
            def trial(_runtime, model, *_args):
                order.append(model.name)
                return {'status': 'ok', 'measurement': measurement()}
            with mock.patch.object(sys, 'argv', argv), mock.patch.object(benchmark, 'run_trial', side_effect=trial), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(benchmark.main(), 0)
            self.assertEqual(order, ['a.nexus', 'b.nexus', 'c.nexus', 'b.nexus', 'c.nexus', 'a.nexus',
                                     'a.nexus', 'b.nexus', 'c.nexus', 'b.nexus', 'c.nexus', 'a.nexus',
                                     'c.nexus', 'a.nexus', 'b.nexus'])
            report = json.loads(output.read_text())
            recorded = sorted((t['sequence'], item['path'], phase, t['round']) for item in report['models']
                              for phase in ('warmups', 'trials') for t in item[phase])
            self.assertEqual([Path(row[1]).name for row in recorded], order)
            self.assertEqual([row[0] for row in recorded], list(range(1, 16)))
            self.assertEqual([row[3] for row in recorded], [1]*3 + [2]*3 + [1]*3 + [2]*3 + [3]*3)

    def test_model_change_invalidates_its_evidence_but_other_models_continue(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, first, second, output = (root / x for x in ('runtime', 'a', 'b', 'report'))
            for path in (runtime, first, second):
                path.write_bytes(b'fixture')
            argv = ['benchmark', '--runtime', str(runtime), '--model', str(first), '--model', str(second),
                    '--output', str(output), '--prompt', 'test', '--tokens', '4', '--warmups', '0',
                    '--repetitions', '2', '--target-tps', '1', '--recommend-variant']
            calls = []
            def trial(_runtime, model, *_args):
                calls.append(model.name)
                if model == first:
                    model.write_bytes(b'changed model content')
                return {'status': 'ok', 'measurement': measurement()}
            with mock.patch.object(sys, 'argv', argv), mock.patch.object(benchmark, 'run_trial', side_effect=trial), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(benchmark.main(), 1)
            report = json.loads(output.read_text())
            self.assertEqual(calls, ['a', 'b', 'b'])
            self.assertEqual(report['status'], 'incomplete')
            self.assertEqual(report['models'][0]['integrity_status'], 'changed_or_unavailable')
            self.assertEqual(report['models'][0]['summary']['target_status'], 'insufficient_evidence')
            self.assertEqual(report['models'][0]['summary']['evidence_invalid_reason'], 'model_changed_or_unavailable')
            self.assertEqual(report['models'][1]['summary']['target_status'], 'met_for_tested_workload')
            self.assertEqual(report['variant_recommendation']['status'], 'insufficient_evidence')

    def test_runtime_change_stops_calls_and_invalidates_all_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, first, second, output = (root / x for x in ('runtime', 'a', 'b', 'report'))
            for path in (runtime, first, second):
                path.write_bytes(b'fixture')
            argv = ['benchmark', '--runtime', str(runtime), '--model', str(first), '--model', str(second),
                    '--output', str(output), '--prompt', 'test', '--tokens', '4', '--warmups', '0',
                    '--repetitions', '2', '--target-tps', '1', '--recommend-variant']
            def trial(*_args):
                runtime.write_bytes(b'changed runtime')
                return {'status': 'ok', 'measurement': measurement()}
            with mock.patch.object(sys, 'argv', argv), mock.patch.object(benchmark, 'run_trial', side_effect=trial) as run, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(benchmark.main(), 1)
                self.assertEqual(run.call_count, 1)
            report = json.loads(output.read_text())
            self.assertEqual(report['status'], 'incomplete')
            self.assertEqual(report['runtime']['integrity_status'], 'changed_or_unavailable')
            self.assertTrue(all(m['summary']['target_status'] == 'insufficient_evidence' for m in report['models']))
            self.assertTrue(all(m['summary']['evidence_invalid_reason'] == 'runtime_changed_or_unavailable' for m in report['models']))
            self.assertEqual(report['variant_recommendation']['status'], 'insufficient_evidence')

    def test_hashes_before_and_after_and_fails_if_hashes_disagree(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, model, output = (root / x for x in ('runtime', 'model', 'report'))
            runtime.write_bytes(b'fixture runtime')
            model.write_bytes(b'fixture model')
            argv = ['benchmark', '--runtime', str(runtime), '--model', str(model), '--output', str(output),
                    '--prompt', 'test', '--tokens', '4', '--warmups', '0', '--repetitions', '2', '--hash-models']
            with mock.patch.object(sys, 'argv', argv), mock.patch.object(benchmark, 'run_trial', return_value={'status': 'ok', 'measurement': measurement()}), mock.patch.object(benchmark, 'sha256_file', wraps=benchmark.sha256_file) as hash_file, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(benchmark.main(), 0)
                self.assertEqual([c.args[0] for c in hash_file.call_args_list].count(model), 2)
                self.assertEqual([c.args[0] for c in hash_file.call_args_list].count(runtime), 2)
            report = json.loads(output.read_text())
            self.assertEqual(report['models'][0]['integrity_status'], 'metadata_and_sha256_unchanged')
            self.assertEqual(report['runtime']['integrity_status'], 'metadata_and_sha256_unchanged')
            # Simulate content disagreement despite equal metadata observations.
            real_hash = benchmark.sha256_file
            calls = 0
            def differing_hash(path):
                nonlocal calls
                if path == model:
                    calls += 1
                    if calls == 2:
                        return '0' * 64
                return real_hash(path)
            with mock.patch.object(sys, 'argv', argv), mock.patch.object(benchmark, 'run_trial', return_value={'status': 'ok', 'measurement': measurement()}), mock.patch.object(benchmark, 'sha256_file', side_effect=differing_hash), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(benchmark.main(), 1)
            report = json.loads(output.read_text())
            self.assertEqual(report['models'][0]['integrity_status'], 'changed_or_unavailable')
            self.assertEqual(report['models'][0]['summary']['target_status'], 'insufficient_evidence')

    def test_interrupted_final_integrity_check_does_not_claim_target_met(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, model, output = (root / x for x in ('runtime', 'model', 'report'))
            runtime.write_bytes(b'fixture runtime')
            model.write_bytes(b'fixture model')
            argv = ['benchmark', '--runtime', str(runtime), '--model', str(model), '--output', str(output),
                    '--prompt', 'test', '--tokens', '4', '--warmups', '0', '--repetitions', '2', '--target-tps', '1']
            real_hash = benchmark.sha256_file
            calls = 0
            def interrupted_hash(path):
                nonlocal calls
                if path == runtime:
                    calls += 1
                    if calls == 2:
                        raise KeyboardInterrupt
                return real_hash(path)
            with mock.patch.object(sys, 'argv', argv), mock.patch.object(benchmark, 'run_trial', side_effect=lambda *_: {'status': 'ok', 'measurement': measurement()}), mock.patch.object(benchmark, 'sha256_file', side_effect=interrupted_hash), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(benchmark.main(), 130)
            report = json.loads(output.read_text())
            self.assertEqual(report['status'], 'interrupted')
            self.assertEqual(report['runtime']['integrity_status'], 'pending')
            self.assertEqual(report['models'][0]['summary']['target_status'], 'pending_integrity_check')
            self.assertNotIn('variant_recommendation', report)

    def test_file_observation_detects_replacement_and_missing_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            model, replacement = root / 'model', root / 'replacement'
            model.write_bytes(b'old')
            replacement.write_bytes(b'new')
            snapshot = benchmark.file_snapshot(model)
            old_hash = benchmark.sha256_file(model)
            os.replace(replacement, model)
            self.assertFalse(benchmark.file_unchanged(model, snapshot))
            self.assertFalse(benchmark.hash_unchanged(model, snapshot, old_hash))
            model.unlink()
            self.assertFalse(benchmark.file_unchanged(model, snapshot))

    def test_no_clobber_refuses_existing_paths_before_trials(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, model, output = root / 'runtime', root / 'model', root / 'report'
            runtime.write_bytes(b'fixture')
            model.write_bytes(b'fixture')
            output.write_text('previous')
            argv = ['benchmark', '--runtime', str(runtime), '--model', str(model), '--output', str(output),
                    '--prompt', 'test', '--no-clobber']
            with mock.patch.object(sys, 'argv', argv), mock.patch.object(benchmark, 'run_trial') as run:
                with self.assertRaises(FileExistsError):
                    benchmark.main()
                run.assert_not_called()
            self.assertEqual(output.read_text(), 'previous')
            output.unlink()
            benchmark.write_report(output, {'status': 'running'}, no_clobber=True)
            with self.assertRaises(FileExistsError):
                benchmark.write_report(output, {'status': 'other'}, no_clobber=True)
            self.assertEqual(json.loads(output.read_text())['status'], 'running')
            self.assertEqual(list(root.glob('.nexus-native-bench-*')), [])

    def test_concurrent_no_clobber_claim_has_exactly_one_winner(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'report.json'
            def claim(index):
                try:
                    benchmark.write_report(output, {'writer': index}, no_clobber=True)
                    return True
                except FileExistsError:
                    return False
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
                results = list(executor.map(claim, range(2)))
            self.assertEqual(sorted(results), [False, True])
            self.assertIn(json.loads(output.read_text())['writer'], (0, 1))
            self.assertEqual(list(Path(directory).glob('.nexus-native-bench-*')), [])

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

    @unittest.skipIf(sys.platform == 'win32', 'fixture uses a Unix shebang')
    def test_cli_rotates_actual_subprocess_invocations_and_preserves_existing_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, first, second, output, log = (root / name for name in ('runtime', 'a.nexus', 'b.nexus', 'report', 'order'))
            runtime.write_text('#!/usr/bin/env python3\nimport json, os, pathlib, sys\n'
                               'with open(os.environ["NEXUS_FIXTURE_ORDER"], "a") as f: f.write(pathlib.Path(sys.argv[2]).name + "\\n")\n'
                               'print(json.dumps(' + repr(measurement()) + '))\n', encoding='utf-8')
            runtime.chmod(0o755)
            first.write_bytes(b'fixture-a')
            second.write_bytes(b'fixture-b')
            argv = [sys.executable, str(ROOT / 'scripts' / 'benchmark-native.py'), '--runtime', str(runtime),
                    '--model', str(first), '--model', str(second), '--output', str(output), '--prompt', 'test',
                    '--tokens', '4', '--warmups', '1', '--repetitions', '2', '--no-clobber']
            env = dict(os.environ, NEXUS_FIXTURE_ORDER=str(log))
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=10, env=env)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(log.read_text().splitlines(), ['a.nexus', 'b.nexus', 'a.nexus', 'b.nexus', 'b.nexus', 'a.nexus'])
            original = output.read_bytes()
            again = subprocess.run(argv, capture_output=True, text=True, timeout=10, env=env)
            self.assertNotEqual(again.returncode, 0)
            self.assertEqual(output.read_bytes(), original)
            self.assertEqual(len(log.read_text().splitlines()), 6)

    @unittest.skipIf(sys.platform == 'win32', 'fixture uses a Unix shebang')
    def test_cli_invalidates_actual_subprocess_result_when_model_changes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, model, output, log = (root / name for name in ('runtime', 'model', 'report', 'order'))
            runtime.write_text('#!/usr/bin/env python3\nimport json, os, pathlib, sys\n'
                               'pathlib.Path(sys.argv[2]).write_bytes(b"altered fixture")\n'
                               'with open(os.environ["NEXUS_FIXTURE_ORDER"], "a") as f: f.write("call\\n")\n'
                               'print(json.dumps(' + repr(measurement()) + '))\n', encoding='utf-8')
            runtime.chmod(0o755)
            model.write_bytes(b'fixture')
            argv = [sys.executable, str(ROOT / 'scripts' / 'benchmark-native.py'), '--runtime', str(runtime),
                    '--model', str(model), '--output', str(output), '--prompt', 'test', '--tokens', '4',
                    '--warmups', '0', '--repetitions', '2', '--target-tps', '1']
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=10, env=dict(os.environ, NEXUS_FIXTURE_ORDER=str(log)))
            self.assertEqual(proc.returncode, 1, proc.stderr)
            report = json.loads(output.read_text())
            self.assertEqual(report['status'], 'incomplete')
            self.assertEqual(report['models'][0]['integrity_status'], 'changed_or_unavailable')
            self.assertEqual(report['models'][0]['summary']['target_status'], 'insufficient_evidence')
            self.assertEqual(log.read_text().splitlines(), ['call'])

    def test_prevents_output_overwriting_model(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runtime, model = root / "runtime", root / "model.tmp"
            runtime.write_bytes(b"fixture")
            model.write_bytes(b"model")
            for output in (model, runtime):
                argv = ["benchmark", "--runtime", str(runtime), "--model", str(model), "--output", str(output), "--prompt", "test"]
                with mock.patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        benchmark.main()
                self.assertEqual(model.read_bytes(), b"model")
            # A model named like the old fixed temporary file is no longer touched.
            benchmark.write_report(root / "model", {"status": "running"})
            self.assertEqual(model.read_bytes(), b"model")

    def test_rejects_invalid_target(self) -> None:
        for value in ("0", "-1", "nan", "inf"):
            with self.assertRaises(Exception):
                benchmark.positive_float(value)


if __name__ == "__main__":
    unittest.main()
