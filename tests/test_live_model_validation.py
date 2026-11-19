"""Deterministic checks for live-model validation assertion semantics."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


RUNNER_PATH = Path(__file__).resolve().parents[1] / "scripts" / "live-model-validation.py"
SPEC = importlib.util.spec_from_file_location("live_model_validation", RUNNER_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Cannot load live-model validation runner at {RUNNER_PATH}")
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)

VALIDATOR_PATH = Path(__file__).resolve().parents[1] / "scripts" / "validate-all.py"
VALIDATOR_SPEC = importlib.util.spec_from_file_location("validate_all", VALIDATOR_PATH)
if VALIDATOR_SPEC is None or VALIDATOR_SPEC.loader is None:
    raise RuntimeError(f"Cannot load validation runner at {VALIDATOR_PATH}")
VALIDATOR = importlib.util.module_from_spec(VALIDATOR_SPEC)
VALIDATOR_SPEC.loader.exec_module(VALIDATOR)

TIER5_PATH = Path(__file__).resolve().parents[1] / "tests" / "security" / "run_tier5.py"
TIER5_SPEC = importlib.util.spec_from_file_location("run_tier5", TIER5_PATH)
if TIER5_SPEC is None or TIER5_SPEC.loader is None:
    raise RuntimeError(f"Cannot load Tier 5 runner at {TIER5_PATH}")
TIER5 = importlib.util.module_from_spec(TIER5_SPEC)
TIER5_SPEC.loader.exec_module(TIER5)


class WindowsCommandTests(unittest.TestCase):
    def test_batch_shim_command_quotes_paths_without_cmd_s_quote_stripping(self) -> None:
        invocation = VALIDATOR.windows_batch_invocation(
            [r"C:\Program Files\nodejs\npm.CMD", "ci", "--no-audit"],
            r"C:\Windows\system32\cmd.exe",
        )
        self.assertEqual(
            invocation,
            [r"C:\Windows\system32\cmd.exe", "/d", "/c", "call", r"C:\Program Files\nodejs\npm.CMD", "ci", "--no-audit"],
        )
        self.assertEqual(
            subprocess.list2cmdline(invocation),
            r'C:\Windows\system32\cmd.exe /d /c call "C:\Program Files\nodejs\npm.CMD" ci --no-audit',
        )

    def test_tier5_uses_same_windows_batch_form(self) -> None:
        windows = SimpleNamespace(name="nt", environ={"COMSPEC": r"C:\Windows\system32\cmd.exe"})
        with mock.patch.object(TIER5, "os", windows), mock.patch.object(
            TIER5.shutil, "which", return_value=r"C:\Program Files\nodejs\npm.CMD"
        ):
            command = TIER5.platform_command(["npm", "test", "--workspace", "@nexus-engine/mcp-gateway"])
        self.assertEqual(command[:5], [r"C:\Windows\system32\cmd.exe", "/d", "/c", "call", r"C:\Program Files\nodejs\npm.CMD"])
        self.assertIn(r'call "C:\Program Files\nodejs\npm.CMD" test', subprocess.list2cmdline(command))

    @unittest.skipUnless(sys.platform == "win32", "requires the real Windows command interpreter")
    def test_real_windows_batch_path_with_spaces_and_exit_status(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nexus cmd ") as directory:
            shim = Path(directory) / "fake npm.cmd"
            shim.write_text("@echo off\r\necho ARG=%1\r\nexit /b 37\r\n", encoding="ascii")
            with mock.patch.object(TIER5.shutil, "which", return_value=str(shim)):
                command = TIER5.platform_command(["npm", "test"])
            result = subprocess.run(command, text=True, capture_output=True, check=False)
            self.assertEqual(result.returncode, 37, result.stderr)
            self.assertIn("ARG=test", result.stdout)


class MarkerAssertionTests(unittest.TestCase):
    def test_numeric_expected_value_requires_complete_number(self) -> None:
        self.assertTrue(RUNNER.marker_present("42", "42"))
        self.assertTrue(RUNNER.marker_present(" 42.", "42"))
        self.assertTrue(RUNNER.marker_present("The result is 42!", "42"))
        self.assertFalse(RUNNER.marker_present(".42", "42"))
        self.assertFalse(RUNNER.marker_present("+42", "42"))
        self.assertFalse(RUNNER.marker_present("142", "42"))
        self.assertFalse(RUNNER.marker_present("42.5", "42"))
        self.assertFalse(RUNNER.marker_present("-42", "42"))

    def test_text_marker_is_case_insensitive_substring(self) -> None:
        self.assertTrue(RUNNER.marker_present("result: nexus_live_ok_7319", "NEXUS_LIVE_OK_7319"))
        self.assertFalse(RUNNER.marker_present("marker is missing", "NEXUS_LIVE_OK_7319"))

    def test_exact_response_requires_only_the_requested_answer(self) -> None:
        self.assertTrue(RUNNER.exact_response("  NEXUS_LIVE_OK_7319\n", "NEXUS_LIVE_OK_7319"))
        self.assertFalse(RUNNER.exact_response("nexus_live_ok_7319", "NEXUS_LIVE_OK_7319"))
        self.assertFalse(RUNNER.exact_response("NEXUS_LIVE_OK_7319, here it is", "NEXUS_LIVE_OK_7319"))
        self.assertTrue(RUNNER.exact_response(" 42\n", "42"))
        for response in ("142", "42.", "The result is 42", "42\n43", "-42"):
            with self.subTest(response=response):
                self.assertFalse(RUNNER.exact_response(response, "42"))
        self.assertTrue(RUNNER.marker_present("The result is 42", "42"))

    def test_legacy_console_encoding_cannot_abort_runner(self) -> None:
        rendered = RUNNER.console_compatible_text("model says Ċ and café", "cp1252")
        rendered.encode("cp1252")
        self.assertNotIn("Ċ", rendered)

    def test_report_preserves_unicode_on_legacy_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            raw = io.BytesIO()
            console = io.TextIOWrapper(raw, encoding="cp1252", write_through=True)
            report = {"status": "failed", "response": "Ċ"}
            with contextlib.redirect_stdout(console):
                code = RUNNER.finish(report, Path(directory), 1)
            self.assertEqual(code, 1)
            self.assertEqual(json.loads((Path(directory) / "live-model-validation.json").read_text(encoding="utf-8"))["response"], "Ċ")
            self.assertIn('"response": "?"', raw.getvalue().decode("cp1252"))

    def test_command_preserves_unicode_log_with_legacy_stdout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            raw = io.BytesIO()
            console = io.TextIOWrapper(raw, encoding="cp1252", write_through=True)
            with contextlib.redirect_stdout(console):
                code, output = RUNNER.run_logged(
                    "unicode",
                    [sys.executable, "-c", "print('\\u010a and caf\\u00e9')"],
                    Path(directory),
                    env={**os.environ, "PYTHONIOENCODING": "utf-8"},
                )
            self.assertEqual(code, 0)
            self.assertIn("Ċ and café", output)
            self.assertIn("Ċ and café", (Path(directory) / "unicode.log").read_text(encoding="utf-8"))
            self.assertIn("? and café", raw.getvalue().decode("cp1252"))


class DebugEvidenceTests(unittest.TestCase):
    def test_caught_live_exception_is_saved_with_full_traceback(self) -> None:
        checks: list[dict] = []
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                raise ValueError("diagnostic failure")
            except ValueError as exc:
                RUNNER.append_check(checks, "test", "failed", error=str(exc))
        self.assertIn("Traceback (most recent call last)", checks[0]["traceback"])
        self.assertIn("ValueError: diagnostic failure", checks[0]["traceback"])

    def test_subprocess_spawn_exception_is_logged_with_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(RUNNER.subprocess, "run", side_effect=OSError("spawn failed")), contextlib.redirect_stdout(io.StringIO()):
            code, _ = RUNNER.run_logged("spawn", ["fake"], Path(directory))
            log = (Path(directory) / "spawn.log").read_text(encoding="utf-8")
        self.assertEqual(code, 127)
        self.assertIn("Traceback (most recent call last)", log)
        self.assertIn("spawn failed", log)

    def test_validator_keeps_full_utf8_output_and_reports_missing_json(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = VALIDATOR.ValidationRun(root, stream=True)
            self.assertEqual(runner.env["RUST_BACKTRACE"], "full")
            self.assertEqual(runner.env["CARGO_PROFILE_RELEASE_DEBUG"], "2")
            self.assertEqual(runner.env["PYTHONFAULTHANDLER"], "1")
            self.assertEqual(runner.env["PYTHONIOENCODING"], "utf-8")
            self.assertIn("--trace-uncaught", runner.env["NODE_OPTIONS"])
            raw = io.BytesIO()
            console = io.TextIOWrapper(raw, encoding="cp1252", write_through=True)
            with contextlib.redirect_stdout(console):
                status = runner.step("unicode", ["-c", "print('Ċ' * 7000)"], executable=sys.executable, report=root / "missing.json")
            self.assertEqual(status, "failed")
            log = (root / runner.results[-1]["log"]).read_text(encoding="utf-8")
            self.assertIn("Ċ" * 7000, log)
            self.assertIn("did not create its expected report", log)
            self.assertIn(b"?" * 100, raw.getvalue())

    def test_tier5_records_spawn_traceback_and_requests_utf8_full_backtraces(self) -> None:
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            report_path = Path(directory) / "report.json"
            stack.enter_context(mock.patch.object(sys, "argv", ["tier5", "--report", str(report_path)]))
            run = stack.enter_context(mock.patch.object(TIER5.subprocess, "run", side_effect=OSError("tier5 spawn failed")))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(TIER5.main(), 1)
            report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "blocked")
        self.assertIn("Traceback (most recent call last)", report["results"][0]["output"])
        self.assertEqual(run.call_args.kwargs["encoding"], "utf-8")
        self.assertEqual(run.call_args.kwargs["env"]["RUST_BACKTRACE"], "full")

    def test_archive_includes_scratch_logs_but_not_scratch_fixtures_or_models(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("summary.json", "scratch/run/proxy.log", "scratch/run/private.txt", "scratch/run/state.db", "state.sqlite3-wal", "model.nexus", ".env.local", "private.key"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            self.assertTrue(VALIDATOR.include_in_archive(root / "summary.json", root))
            self.assertTrue(VALIDATOR.include_in_archive(root / "scratch/run/proxy.log", root))
            for name in ("scratch/run/private.txt", "scratch/run/state.db", "state.sqlite3-wal", "model.nexus", ".env.local", "private.key"):
                self.assertFalse(VALIDATOR.include_in_archive(root / name, root), name)

    def test_entrypoints_have_the_same_cli(self) -> None:
        commands = [RUNNER_PATH.parent / "run-all.py", VALIDATOR_PATH]
        output = [subprocess.run([sys.executable, str(path), "--help"], capture_output=True, text=True, check=True).stdout for path in commands]
        self.assertEqual(output[0], output[1])


class MultiModelValidationTests(unittest.TestCase):
    def test_selected_models_run_independently_with_separate_artifacts(self) -> None:
        runner = mock.Mock()
        runner.results = [{"name": "cargo-release-build", "status": "passed"}]
        runner.step.side_effect = ["failed", "blocked", "passed", "passed"]
        models = ["llama3.2:1b", "gemma4:12b", "codestral:22b", "qwen3-coder:30b"]
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        VALIDATOR.run_live_model_validations(
            runner, root, "python", models, "http://ollama", "q8_0", "store", 900, 7200,
        )
        self.assertEqual(runner.step.call_count, 4)
        for index, (call, tag) in enumerate(zip(runner.step.call_args_list, models), 1):
            name, command = call.args
            self.assertEqual(name, f"live-ollama-model-validation-{index:02d}")
            self.assertEqual(command[command.index("--model") + 1], tag)
            self.assertEqual(command[command.index("--timeout") + 1], "900")
            self.assertEqual(command[command.index("--compile-timeout") + 1], "7200")
            self.assertEqual(command[command.index("--models-dir") + 1], "store")
            self.assertEqual(call.kwargs["report"], root / "live-model" / f"{index:02d}" / "live-model-validation.json")
            self.assertNotIn("--direct-only", command)
        summary = json.loads((root / "live-model/comparison-summary.json").read_text(encoding="utf-8"))
        self.assertEqual([row["model"] for row in summary["models"]], models)
        self.assertEqual([row["status"] for row in summary["models"]], ["failed", "blocked", "passed", "passed"])
        self.assertTrue(all(row["comparison"] is None for row in summary["models"]))

    def test_single_model_keeps_existing_report_path(self) -> None:
        runner = mock.Mock()
        runner.results = [{"name": "cargo-release-build", "status": "failed"}]
        runner.step.return_value = "blocked"
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        VALIDATOR.run_live_model_validations(runner, root, "python", [RUNNER.MODEL_TAG], "http://ollama", "q8_0", None, 180, 1800)
        self.assertEqual(runner.step.call_args.args[0], "live-ollama-model-validation")
        self.assertIn("--direct-only", runner.step.call_args.args[1])
        self.assertEqual(runner.step.call_args.kwargs["report"], root / "live-model/live-model-validation.json")

    def test_default_models_and_explicit_override(self) -> None:
        expected = ["llama3.2:1b", "gemma4:12b", "codestral:22b", "qwen3-coder:30b"]
        self.assertEqual(VALIDATOR.select_live_models([]), expected)
        self.assertEqual(VALIDATOR.select_live_models(["CODESTRAL:22B", "other:1b"]), expected + ["other:1b"])
        self.assertEqual(VALIDATOR.select_live_models(["codestral:22b"], False), ["llama3.2:1b", "codestral:22b"])

    def test_aggregate_reads_each_existing_model_comparison(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        runner = mock.Mock()
        runner.results = [{"name": "cargo-release-build", "status": "passed"}]

        def step(name: str, command: list[str], **kwargs: object) -> str:
            report = kwargs["report"]
            report.parent.mkdir(parents=True, exist_ok=True)
            report.write_text(json.dumps({"comparison": {"tests": [{"name": command[command.index("--model") + 1]}]}}), encoding="utf-8")
            return "passed"

        runner.step.side_effect = step
        models = ["one:1b", "two:2b"]
        VALIDATOR.run_live_model_validations(runner, root, "python", models, "http://ollama", "q8_0", None, 30, 60)
        summary = json.loads((root / "live-model/comparison-summary.json").read_text(encoding="utf-8"))
        self.assertEqual([entry["comparison"]["tests"][0]["name"] for entry in summary["models"]], models)

    def test_direct_and_middleware_send_same_requested_chat_body(self) -> None:
        with mock.patch.object(RUNNER, "http_json", return_value=(200, {"message": {"content": "42"}}, 0.1)) as http:
            RUNNER.request_chat("http://ollama", "test:1b", "What is 19 + 23?", 10)
            RUNNER.request_chat("http://proxy", "test:1b", "What is 19 + 23?", 10)
        direct, middleware = http.call_args_list
        self.assertEqual(direct.kwargs["body"], middleware.kwargs["body"])
        self.assertEqual(direct.kwargs["body"]["options"], {"temperature": 0, "num_predict": 64, "seed": 42})
        self.assertNotEqual(direct.args[0], middleware.args[0])

    def test_comparison_distinguishes_matching_wrong_answer_from_missing(self) -> None:
        checks = [
            {"name": "ollama_direct_simple_arithmetic", "status": "failed", "response": "142", "elapsed_seconds": 1.0},
            {"name": "middleware_chat_simple_arithmetic", "status": "failed", "response": "142", "elapsed_seconds": 2.0},
        ]
        row = next(row for row in RUNNER.compare_answers(checks)["tests"] if row["name"] == "simple_arithmetic")
        self.assertTrue(row["matches_direct_response"]["middleware"])
        self.assertEqual(row["paths"]["middleware"]["status"], "failed")
        self.assertIsNone(row["matches_direct_response"]["converted_http"])
        self.assertEqual(row["paths"]["converted_http"]["status"], "not_run")

    def test_duplicate_and_invalid_model_options_fail_before_run_creation(self) -> None:
        cases = [
            ["--additional-model", "LLAMA3.2:1B"],
            ["--additional-model", "codestral:22b", "--additional-model", "CODESTRAL:22B"],
            ["--additional-model", " codestral:22b"],
            ["--live-model-compile-timeout", "0"],
        ]
        for args in cases:
            with self.subTest(args=args), mock.patch.object(sys, "argv", ["validator", *args]), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    VALIDATOR.main()
                self.assertEqual(error.exception.code, 2)

    def test_direct_only_collects_baseline_and_marks_nexus_unavailable(self) -> None:
        def chat(base: str, model: str, prompt: str, timeout: float) -> tuple[str, dict, float]:
            expected = next(test["expected"] for test in RUNNER.PROMPTS if test["prompt"] == prompt)
            return expected, {"message": {"content": expected}}, 0.01

        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "argv", ["runner", "--output-dir", directory, "--direct-only"]))
            stack.enter_context(mock.patch.object(RUNNER, "http_json", return_value=(200, {"models": [{"name": RUNNER.MODEL_TAG}]}, 0.01)))
            baseline = stack.enter_context(mock.patch.object(RUNNER, "request_chat", side_effect=chat))
            popen = stack.enter_context(mock.patch.object(RUNNER.subprocess, "Popen"))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(RUNNER.main(), 2)
            report = json.loads((Path(directory) / "live-model-validation.json").read_text(encoding="utf-8"))
            comparison = json.loads((Path(directory) / "answer-comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(baseline.call_count, len(RUNNER.PROMPTS))
        popen.assert_not_called()
        self.assertEqual(report["status"], "blocked")
        self.assertEqual(comparison["tests"][0]["paths"]["ollama_direct"]["status"], "passed")
        self.assertEqual(comparison["tests"][0]["paths"]["middleware"]["status"], "not_run")

    def test_missing_native_binaries_does_not_hide_middleware(self) -> None:
        process = mock.Mock()
        process.poll.return_value = None

        def chat(base: str, model: str, prompt: str, timeout: float) -> tuple[str, dict, float]:
            expected = next(test["expected"] for test in RUNNER.PROMPTS if test["prompt"] == prompt)
            return expected, {"message": {"content": expected}}, 0.01

        def http(url: str, **kwargs: object) -> tuple[int, dict, float]:
            if url.endswith("/health"):
                return 200, {"status": "ok"}, 0.01
            return 200, {"models": [{"name": RUNNER.MODEL_TAG}]}, 0.01

        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "argv", ["runner", "--output-dir", directory]))
            stack.enter_context(mock.patch.object(RUNNER, "choose_binary", side_effect=lambda name: Path(name) if name == "nexus-proxy" else None))
            stack.enter_context(mock.patch.object(RUNNER, "http_json", side_effect=http))
            baseline = stack.enter_context(mock.patch.object(RUNNER, "request_chat", side_effect=chat))
            stack.enter_context(mock.patch.object(RUNNER, "request_streaming_chat", return_value=("NEXUS_LIVE_OK_7319", [{"done": True}], 0.01)))
            stack.enter_context(mock.patch.object(RUNNER, "free_port", return_value=15001))
            stack.enter_context(mock.patch.object(RUNNER.subprocess, "Popen", return_value=process))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(RUNNER.main(), 2)
            report = json.loads((Path(directory) / "live-model-validation.json").read_text(encoding="utf-8"))
        self.assertEqual(baseline.call_count, 2 * len(RUNNER.PROMPTS))
        checks = {row["name"]: row["status"] for row in report["checks"]}
        self.assertEqual(checks["middleware_chat_exact_marker"], "passed")
        self.assertEqual(checks["required_native_binaries"], "blocked")

    def test_missing_tag_is_blocked_without_chat_or_model_pull(self) -> None:
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "argv", ["runner", "--output-dir", directory, "--model", "gemma4:12b"]))
            stack.enter_context(mock.patch.object(RUNNER, "choose_binary", side_effect=lambda name: Path(name)))
            stack.enter_context(mock.patch.object(RUNNER, "http_json", return_value=(200, {"models": [{"name": "gemma4:12b-other"}]}, 0.01)))
            chat = stack.enter_context(mock.patch.object(RUNNER, "request_chat"))
            command = stack.enter_context(mock.patch.object(RUNNER, "run_logged"))
            child = stack.enter_context(mock.patch.object(RUNNER.subprocess, "Popen"))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(RUNNER.main(), 2)
            report = json.loads((Path(directory) / "live-model-validation.json").read_text(encoding="utf-8"))
        self.assertEqual(report["model"], "gemma4:12b")
        self.assertEqual(report["status"], "blocked")
        chat.assert_not_called()
        command.assert_not_called()
        child.assert_not_called()

    def test_explicit_model_reaches_all_paths_and_conversion_failure_is_not_hidden(self) -> None:
        model = "codestral:22b"
        process = mock.Mock()
        process.poll.return_value = None
        commands: dict[str, list[str]] = {}

        def http_json(url: str, **kwargs: object) -> tuple[int, dict, float]:
            if url.endswith("/health"):
                return 200, {"status": "ok"}, 0.01
            return 200, {"models": [{"name": model}]}, 0.01

        def logged(name: str, command: list[str], out: Path, **kwargs: object) -> tuple[int, str]:
            commands[name] = command
            if name == "nexus-model-inspect":
                return 0, json.dumps({"kind": "ollama_model", "layer_count": 1, "tensor_count": 1})
            return 1, "unsupported model architecture"

        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "argv", ["runner", "--output-dir", directory, "--model", model]))
            stack.enter_context(mock.patch.object(RUNNER, "choose_binary", side_effect=lambda name: Path(name)))
            stack.enter_context(mock.patch.object(RUNNER, "http_json", side_effect=http_json))
            chat = stack.enter_context(mock.patch.object(RUNNER, "request_chat", return_value=("x", {}, 0.01)))
            stream = stack.enter_context(mock.patch.object(RUNNER, "request_streaming_chat", return_value=("x", [{"done": True}], 0.01)))
            stack.enter_context(mock.patch.object(RUNNER, "run_logged", side_effect=logged))
            stack.enter_context(mock.patch.object(RUNNER, "free_port", return_value=15001))
            stack.enter_context(mock.patch.object(RUNNER.subprocess, "Popen", return_value=process))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(RUNNER.main(), 1)
            report = json.loads((Path(directory) / "live-model-validation.json").read_text(encoding="utf-8"))
        self.assertEqual(report["model"], model)
        self.assertEqual(chat.call_count, 2 * len(RUNNER.PROMPTS))
        self.assertTrue(all(call.args[1] == model for call in chat.call_args_list))
        self.assertEqual(stream.call_args.args[1], model)
        self.assertIn(model, commands["nexus-model-inspect"])
        self.assertIn(model, commands["nexus-model-compile"])
        self.assertEqual(next(c for c in report["checks"] if c["name"] == "ollama_model_to_nexus_compile")["status"], "failed")


class LiveRunnerContinuationTests(unittest.TestCase):
    def test_baseline_failure_does_not_hide_proxy_or_conversion_checks(self) -> None:
        process = mock.Mock()
        process.poll.return_value = None

        def http_json(url: str, **kwargs: object) -> tuple[int, dict, float]:
            if url.endswith("/health"):
                return 200, {"status": "ok", "service": "nexus-runtime"}, 0.01
            if "15002" in url:
                return 200, {"models": [{"name": "llama3.2_1b-q8_0"}]}, 0.01
            return 200, {"models": [{"name": RUNNER.MODEL_TAG}]}, 0.01

        def chat(base: str, model: str, prompt: str, timeout: float) -> tuple[str, dict, float]:
            text = "142" if "11434" in base and "19 + 23" in prompt else (
                "42" if "19 + 23" in prompt else "14" if "sum(x * x" in prompt else "NEXUS_LIVE_OK_7319"
            )
            return text, {"message": {"content": text}}, 0.01

        commands: dict[str, list[str]] = {}

        def logged(name: str, command: list[str], out: Path, **kwargs: object) -> tuple[int, str]:
            commands[name] = command
            if name == "nexus-model-inspect":
                return 0, json.dumps({"kind": "ollama_model", "layer_count": 1, "tensor_count": 1})
            if name == "nexus-model-compile":
                Path(command[command.index("--output") + 1]).write_bytes(b"model")
                return 0, json.dumps({"conversion_report": {"mean_cosine_similarity": 1.0}})
            text = "42" if "arithmetic" in name else "14" if "python_code_reasoning" in name else "NEXUS_LIVE_OK_7319"
            if name == "nexus-runtime-exact_marker":
                text = "NEXUS_LIVE_OK_7319 (extra explanation)"
            return 0, json.dumps({"text": text, "generated_tokens": 1})

        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "argv", ["runner", "--output-dir", directory]))
            stack.enter_context(mock.patch.object(RUNNER, "choose_binary", side_effect=lambda name: Path(name)))
            stack.enter_context(mock.patch.object(RUNNER, "http_json", side_effect=http_json))
            stack.enter_context(mock.patch.object(RUNNER, "request_chat", side_effect=chat))
            stack.enter_context(mock.patch.object(RUNNER, "request_streaming_chat", return_value=("NEXUS_LIVE_OK_7319", [{"done": True}], 0.01)))
            stack.enter_context(mock.patch.object(RUNNER, "run_logged", side_effect=logged))
            stack.enter_context(mock.patch.object(RUNNER, "free_port", side_effect=[15001, 15002]))
            stack.enter_context(mock.patch.object(RUNNER.subprocess, "Popen", return_value=process))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            exit_code = RUNNER.main()
            report = json.loads((Path(directory) / "live-model-validation.json").read_text(encoding="utf-8"))
            raw_result = json.loads((Path(directory) / "converted-runtime-exact_marker.json").read_text(encoding="utf-8"))

        self.assertTrue(raw_result["expected_marker_found"])
        self.assertFalse(raw_result["exact_response_match"])
        statuses = {item["name"]: item["status"] for item in report["checks"]}
        self.assertEqual(exit_code, 1)
        self.assertEqual(statuses["ollama_direct_simple_arithmetic"], "failed")
        self.assertEqual(statuses["middleware_chat_exact_marker"], "passed")
        self.assertEqual(statuses["ollama_model_to_nexus_compile"], "passed")
        self.assertEqual(statuses["converted_model_prompt_exact_marker"], "failed")
        self.assertEqual(statuses["converted_model_chat_exact_marker"], "passed")
        self.assertNotIn("--chat", commands["nexus-runtime-exact_marker"])
        self.assertIn("--chat", commands["nexus-runtime-chat-exact_marker"])
        self.assertEqual(statuses["converted_runtime_http_streaming"], "passed")
        self.assertEqual(report["status"], "failed")


if __name__ == "__main__":
    unittest.main()
