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


class StreamingEvidenceTests(unittest.TestCase):
    def response(self, *chunks: dict) -> mock.MagicMock:
        result = mock.MagicMock()
        result.status = 200
        result.__enter__.return_value = result
        result.__iter__.return_value = iter(json.dumps(chunk).encode("utf-8") + b"\n" for chunk in chunks)
        return result

    def test_ndjson_error_chunk_is_not_reported_as_missing_content(self) -> None:
        response = self.response({"error": {"message": "missing expert"}})
        with mock.patch.object(RUNNER.urllib.request, "urlopen", return_value=response):
            with self.assertRaisesRegex(RuntimeError, "missing expert"):
                RUNNER.request_streaming_chat("http://example", "model", "test", 1)

    def test_stream_http_error_preserves_response_body(self) -> None:
        error = RUNNER.urllib.error.HTTPError("http://example", 500, "failure", {}, io.BytesIO(b"out of memory"))
        with mock.patch.object(RUNNER.urllib.request, "urlopen", side_effect=error):
            with self.assertRaisesRegex(RuntimeError, "HTTP 500: out of memory"):
                RUNNER.request_streaming_chat("http://example", "model", "test", 1)

    def test_incomplete_or_thinking_only_streams_fail_with_evidence(self) -> None:
        incomplete = self.response({"message": {"content": "answer"}, "done": False})
        with mock.patch.object(RUNNER.urllib.request, "urlopen", return_value=incomplete):
            with self.assertRaisesRegex(RuntimeError, "without a done=true"):
                RUNNER.request_streaming_chat("http://example", "model", "test", 1)
        thinking = self.response({"message": {"thinking": "reasoning"}, "done": False}, {"done": True, "done_reason": "length"})
        with mock.patch.object(RUNNER.urllib.request, "urlopen", return_value=thinking):
            with self.assertRaisesRegex(RuntimeError, 'length.*reasoning'):
                RUNNER.request_streaming_chat("http://example", "model", "test", 1)

    def test_failed_stream_preserves_chunks_and_chained_traceback(self) -> None:
        response = self.response({"message": {"thinking": "private reasoning"}, "done": False}, {"error": "model failure"})
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(RUNNER.urllib.request, "urlopen", return_value=response):
            try:
                RUNNER.request_streaming_chat("http://example", "model", "test", 1)
                self.fail("expected streaming failure")
            except RUNNER.StreamChatError as error:
                RUNNER.save_stream_error(Path(directory), "stream.json", RUNNER.PROMPTS[0], error)
            saved = json.loads((Path(directory) / "stream.json").read_text(encoding="utf-8"))
        self.assertEqual(len(saved["chunks"]), 2)
        self.assertEqual(saved["chunks"][0]["message"]["thinking"], "private reasoning")
        self.assertEqual(saved["http_status"], 200)
        self.assertIn("Traceback (most recent call last)", saved["traceback"])
        self.assertIn("model failure", saved["traceback"])

    def test_malformed_stream_preserves_parsed_chunks_and_invalid_line(self) -> None:
        response = self.response({"message": {"content": "partial"}, "done": False})
        response.__iter__.return_value = iter([b'{"message":{"content":"partial"},"done":false}\n', b'{not json}\n'])
        with mock.patch.object(RUNNER.urllib.request, "urlopen", return_value=response):
            with self.assertRaises(RUNNER.StreamChatError) as caught:
                RUNNER.request_streaming_chat("http://example", "model", "test", 1)
        self.assertEqual(caught.exception.chunks[0]["message"]["content"], "partial")
        self.assertEqual(caught.exception.invalid_line, "{not json}")
        self.assertIsInstance(caught.exception.__cause__, json.JSONDecodeError)

    def test_stream_http_failure_preserves_bounded_body_and_truncation(self) -> None:
        body = b"X" * (1024 * 1024 + 100)
        error = RUNNER.urllib.error.HTTPError("http://example", 500, "failure", {}, io.BytesIO(body))
        with mock.patch.object(RUNNER.urllib.request, "urlopen", side_effect=error):
            with self.assertRaises(RUNNER.StreamChatError) as caught:
                RUNNER.request_streaming_chat("http://example", "model", "test", 1)
        self.assertEqual(len(caught.exception.body), 1024 * 1024)
        self.assertTrue(caught.exception.body_truncated)
        self.assertEqual(caught.exception.status, 500)

    def test_stream_with_done_and_content_succeeds(self) -> None:
        response = self.response({"message": {"content": "hel"}, "done": False}, {"message": {"content": "lo"}, "done": True})
        with mock.patch.object(RUNNER.urllib.request, "urlopen", return_value=response):
            text, chunks, _ = RUNNER.request_streaming_chat("http://example", "model", "test", 1)
        self.assertEqual(text, "hello")
        self.assertEqual(len(chunks), 2)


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

    def test_successful_json_stdout_is_not_contaminated_by_full_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            code, output = RUNNER.run_logged("separate", [sys.executable, "-c", "import sys; print('{\\\"ok\\\": true}'); print('trace ' + 'x'*9000, file=sys.stderr)"], Path(directory))
            log = (Path(directory) / "separate.log").read_text(encoding="utf-8")
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(output)["ok"])
        self.assertIn("trace " + "x" * 9000, log)
        self.assertIn("# stdout", log)
        self.assertIn("# stderr", log)

    def test_timeout_keeps_partial_streams_and_python_traceback(self) -> None:
        error = RUNNER.subprocess.TimeoutExpired(["fake"], 3, output=b"partial stdout", stderr=b"partial stderr")
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(RUNNER.subprocess, "run", side_effect=error), contextlib.redirect_stdout(io.StringIO()):
            code, output = RUNNER.run_logged("timeout", ["fake"], Path(directory), timeout=3)
            log = (Path(directory) / "timeout.log").read_text(encoding="utf-8")
        self.assertEqual(code, 124)
        for part in ("partial stdout", "partial stderr", "Traceback (most recent call last)", "Timed out after 3 seconds"):
            self.assertIn(part, log)
            self.assertIn(part, output)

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
            for name in ("summary.json", "live-model/01/converted-runtime-chat-exact_marker.json", "live-model/01/nexus-runtime-chat-exact_marker.log", "scratch/run/proxy.log", "scratch/run/private.txt", "scratch/run/state.db", "state.sqlite3-wal", "model.nexus", ".env.local", "private.key"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            self.assertTrue(VALIDATOR.include_in_archive(root / "summary.json", root))
            self.assertTrue(VALIDATOR.include_in_archive(root / "live-model/01/converted-runtime-chat-exact_marker.json", root))
            self.assertTrue(VALIDATOR.include_in_archive(root / "live-model/01/nexus-runtime-chat-exact_marker.log", root))
            self.assertTrue(VALIDATOR.include_in_archive(root / "scratch/run/proxy.log", root))
            for name in ("scratch/run/private.txt", "scratch/run/state.db", "state.sqlite3-wal", "model.nexus", ".env.local", "private.key"):
                self.assertFalse(VALIDATOR.include_in_archive(root / name, root), name)

    def test_entrypoints_have_the_same_cli(self) -> None:
        commands = [RUNNER_PATH.parent / "run-all.py", VALIDATOR_PATH]
        output = [subprocess.run([sys.executable, str(path), "--help"], capture_output=True, text=True, check=True).stdout for path in commands]
        self.assertEqual(output[0], output[1])


class HardwareSnapshotTests(unittest.TestCase):
    def test_gpu_diagnostic_requires_fresh_release_binary(self) -> None:
        runner = mock.Mock()
        root = Path("test-root")
        VALIDATOR.run_gpu_kernel_diagnostic(runner, root, root / "out", "python")
        call = runner.step.call_args
        self.assertEqual(call.args[0], "gpu-kernel-diagnostic")
        self.assertEqual(call.args[1][0], "scripts/gpu-kernel-validation.py")
        self.assertEqual(call.kwargs["needs"], ("cargo-release-build",))
        self.assertEqual(call.kwargs["executable"], "python")
        self.assertEqual(Path(call.args[1][2]).parent, root / "target" / "release")
        self.assertEqual(call.kwargs["report"], root / "out" / "gpu-kernel-diagnostic.json")

    def test_inventory_records_free_space_and_optional_gpu_without_claiming_usage(self) -> None:
        result = SimpleNamespace(returncode=0, stdout="0, GPU A, 20480, 19000\n1, GPU B, 8192, 7000\n", stderr="")
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(VALIDATOR, "first_command", return_value="nvidia-smi"), mock.patch.object(VALIDATOR.subprocess, "run", return_value=result) as run:
            snapshot = VALIDATOR.hardware_snapshot(Path(directory))
        self.assertGreater(snapshot["output_disk"]["total_bytes"], 0)
        self.assertEqual(snapshot["gpu_probe"]["status"], "captured")
        self.assertIn("GPU B", snapshot["gpu_probe"]["output"])
        self.assertIn("does not show", snapshot["gpu_probe"]["note"])
        self.assertIn("memory.free", run.call_args.args[0][1])

    def test_windows_inventory_preserves_both_display_adapters_without_claiming_compute(self) -> None:
        display = SimpleNamespace(returncode=0, stdout='[{"Name":"NVIDIA GPU"},{"Name":"AMD GPU"}]', stderr="")
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(VALIDATOR.sys, "platform", "win32"), mock.patch.object(VALIDATOR, "first_command", side_effect=["powershell.exe", None]), mock.patch.object(VALIDATOR.subprocess, "run", return_value=display):
            snapshot = VALIDATOR.hardware_snapshot(Path(directory))
        adapters = snapshot["windows_display_adapters"]
        self.assertEqual(adapters["status"], "captured")
        self.assertIn("NVIDIA GPU", adapters["output"])
        self.assertIn("AMD GPU", adapters["output"])
        self.assertIn("not verified compute", adapters["note"])
        self.assertEqual(snapshot["gpu_probe"]["status"], "unavailable")

    def test_no_gpu_probe_is_not_a_failed_gate(self) -> None:
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(VALIDATOR, "first_command", return_value=None):
            snapshot = VALIDATOR.hardware_snapshot(Path(directory))
        self.assertEqual(snapshot["gpu_probe"]["status"], "unavailable")

    @unittest.skipUnless(sys.platform == "win32", "requires Windows GlobalMemoryStatusEx")
    def test_windows_reports_physical_memory(self) -> None:
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(VALIDATOR, "first_command", return_value=None):
            snapshot = VALIDATOR.hardware_snapshot(Path(directory))
        self.assertGreater(snapshot["physical_memory"]["total_bytes"], 0)
        self.assertGreater(snapshot["physical_memory"]["available_bytes"], 0)


class MultiModelValidationTests(unittest.TestCase):
    def test_selected_models_run_independently_with_separate_artifacts(self) -> None:
        runner = mock.Mock()
        runner.results = [{"name": "cargo-release-build", "status": "passed"}]
        runner.step.side_effect = ["failed", "blocked", "passed", "passed"]
        models = ["llama3.2:1b", "gemma4:12b", "codestral:22b", "qwen3-coder:30b"]
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        VALIDATOR.run_live_model_validations(
            runner, root, "python", models, "http://ollama", "q8_0", "store", 900, 7200,
            ollama_context=4096, ollama_threads=12, ollama_think="off", max_tokens=256,
            native_ram_budget_mb=65536, skip_native=True,
        )
        self.assertEqual(runner.step.call_count, 4)
        for index, (call, tag) in enumerate(zip(runner.step.call_args_list, models), 1):
            name, command = call.args
            self.assertEqual(name, f"live-ollama-model-validation-{index:02d}")
            self.assertEqual(command[command.index("--model") + 1], tag)
            self.assertEqual(command[command.index("--timeout") + 1], "900")
            self.assertEqual(command[command.index("--compile-timeout") + 1], "7200")
            self.assertEqual(command[command.index("--models-dir") + 1], "store")
            for flag, value in [("--ollama-context", "4096"), ("--ollama-threads", "12"), ("--ollama-think", "off"), ("--max-tokens", "256"), ("--native-ram-budget-mb", "65536")]:
                self.assertEqual(command[command.index(flag) + 1], value)
            self.assertIn("--skip-native", command)
            self.assertIn("--capture-prompt-token-ids", command)
            self.assertNotIn("--no-capture-prompt-token-ids", command)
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

    def test_native_prompt_id_capture_defaults_on_and_can_be_disabled(self) -> None:
        options = RUNNER.shared_generation_options(64)
        self.assertIn("--include-prompt-token-ids", RUNNER.native_cli_generation_options(options))
        self.assertNotIn("--include-prompt-token-ids", RUNNER.native_cli_generation_options(options, capture_prompt_token_ids=False))
        runner = mock.Mock()
        runner.results = [{"name": "cargo-release-build", "status": "passed"}]
        runner.step.return_value = "blocked"
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        VALIDATOR.run_live_model_validations(runner, root, "python", [RUNNER.MODEL_TAG], "http://ollama", "q8_0", None, 30, 60, capture_prompt_token_ids=False)
        self.assertIn("--no-capture-prompt-token-ids", runner.step.call_args.args[1])
        self.assertNotIn("--capture-prompt-token-ids", runner.step.call_args.args[1])

    def test_direct_and_middleware_send_same_requested_chat_body(self) -> None:
        with mock.patch.object(RUNNER, "http_json", return_value=(200, {"message": {"content": "42"}}, 0.1)) as http:
            RUNNER.request_chat("http://ollama", "test:1b", "What is 19 + 23?", 10)
            RUNNER.request_chat("http://proxy", "test:1b", "What is 19 + 23?", 10)
        direct, middleware = http.call_args_list
        self.assertEqual(direct.kwargs["body"], middleware.kwargs["body"])
        self.assertEqual(direct.kwargs["body"]["options"], {"temperature": 0, "num_predict": 64, "seed": 42})
        self.assertNotEqual(direct.args[0], middleware.args[0])

    def test_http_request_sends_bounded_context_threads_and_thinking_option(self) -> None:
        options = {"temperature": 0, "num_predict": 256, "seed": 42, "num_ctx": 4096, "num_thread": 12}
        with mock.patch.object(RUNNER, "http_json", return_value=(200, {"message": {"content": "42"}}, 0.1)) as http:
            RUNNER.request_chat("http://ollama", "test:1b", "prompt", 10, options=options, think=False)
            RUNNER.request_chat("http://proxy", "test:1b", "prompt", 10, options=options, think=False)
        self.assertEqual(http.call_args_list[0].kwargs["body"], http.call_args_list[1].kwargs["body"])
        self.assertEqual(http.call_args.kwargs["body"]["options"], options)
        self.assertIs(http.call_args.kwargs["body"]["think"], False)
        self.assertNotIn("think", RUNNER.chat_request("test", "prompt"))

    def test_failed_chat_response_can_be_saved_in_full(self) -> None:
        payload = {"message": {"content": "", "thinking": "reasoning " * 500}, "done_reason": "length"}
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(RUNNER, "http_json", return_value=(200, payload, 1.5)):
            with self.assertRaises(RUNNER.ChatResponseError) as error:
                RUNNER.request_chat("http://ollama", "test", "prompt", 5)
            RUNNER.save_chat_error(Path(directory), "failed.json", RUNNER.PROMPTS[0], error.exception)
            saved = json.loads((Path(directory) / "failed.json").read_text(encoding="utf-8"))
        self.assertEqual(saved["response"], payload)
        self.assertEqual(saved["http_status"], 200)
        self.assertEqual(saved["elapsed_seconds"], 1.5)

    def test_native_cli_failures_retain_reason_and_log_without_prompt_ids(self) -> None:
        test = RUNNER.PROMPTS[0]
        output = '[nexus-runtime] prompt_token_ids=[123,456]\nerror: Gemma 4 native inference is not supported\n'
        result, check = RUNNER.assess_native_cli(test, 1, output, 'native.log')
        self.assertEqual(check['status'], 'failed')
        self.assertIn('Gemma 4 native inference is not supported', check['error'])
        self.assertEqual(check['command_log'], 'native.log')
        self.assertNotIn('123,456', json.dumps([result, check]))
        row = RUNNER.compare_answers([{'name': 'converted_model_chat_exact_marker', **check}])['tests'][0]
        self.assertIn('Gemma 4', row['paths']['converted_chat_cli']['error'])
        self.assertEqual(row['paths']['converted_chat_cli']['command_log'], 'native.log')

    def test_native_cli_malformed_telemetry_fails_without_raising(self) -> None:
        test = RUNNER.PROMPTS[0]
        for count in [None, 'not-a-number', True, 1.2, 0, -1]:
            with self.subTest(count=count):
                result, check = RUNNER.assess_native_cli(test, 0, json.dumps({'text': test['expected'], 'generated_tokens': count}), 'native.log')
                self.assertEqual(check['status'], 'failed')
                self.assertIn('positive integer', check['error'])
                self.assertFalse(result['telemetry_present'])
        for payload in ['not json', '[]']:
            _, check = RUNNER.assess_native_cli(test, 0, payload, 'native.log')
            self.assertIn('JSON object', check['error'])
        _, check = RUNNER.assess_native_cli(test, 0, json.dumps({'text': test['expected'], 'generated_tokens': 1}), 'native.log')
        self.assertEqual(check['status'], 'passed')
        self.assertIsNone(check['error'])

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

    def test_comparison_keeps_strict_status_and_distinguishes_marker_evidence(self) -> None:
        checks = [
            {"name": "ollama_direct_simple_arithmetic", "status": "failed", "response": "The answer is 42, not 43."},
            {"name": "middleware_chat_simple_arithmetic", "status": "failed", "response": "142"},
            {"name": "converted_model_chat_simple_arithmetic", "status": "passed", "response": " 42\n"},
            {"name": "converted_runtime_http_simple_arithmetic", "status": "failed", "error": "empty", "response_evidence": {"thinking_present": True, "content_present": False, "done_reason": "length"}},
        ]
        row = next(row for row in RUNNER.compare_answers(checks)["tests"] if row["name"] == "simple_arithmetic")
        paths = row["paths"]
        self.assertEqual(paths["ollama_direct"]["status"], "failed")
        self.assertFalse(paths["ollama_direct"]["exact_response_match"])
        self.assertTrue(paths["ollama_direct"]["expected_marker_found"])
        self.assertFalse(paths["middleware"]["expected_marker_found"])
        self.assertTrue(paths["converted_chat_cli"]["exact_response_match"])
        self.assertIsNone(paths["converted_raw_cli"]["expected_marker_found"])
        self.assertIsNone(paths["converted_http"]["exact_response_match"])
        self.assertEqual(paths["converted_http"]["response_evidence"]["done_reason"], "length")

    def test_usage_evidence_preserves_reported_counts_without_claiming_parity(self) -> None:
        direct = RUNNER.response_usage_evidence({"prompt_eval_count": 39, "prompt_eval_cached_count": 20, "eval_count": 2, "done_reason": "stop", "secret": "not copied"})
        middleware = RUNNER.response_usage_evidence({"prompt_eval_count": 326, "eval_count": 2})
        native = RUNNER.response_usage_evidence({"prompt_tokens": 24, "generated_tokens": 1, "cpu_matvecs": 2825, "gpu_q8_matvecs": 0}, native=True)
        self.assertEqual(direct, {"prompt_eval_count": 39, "prompt_eval_cached_count": 20, "eval_count": 2, "done_reason": "stop"})
        self.assertEqual(middleware, {"prompt_eval_count": 326, "eval_count": 2})
        self.assertEqual(native, {"prompt_tokens": 24, "generated_tokens": 1, "cpu_matvecs": 2825, "gpu_q8_matvecs": 0})
        self.assertEqual(RUNNER.response_usage_evidence(None), {})
        checks = [
            {"name": "ollama_direct_simple_arithmetic", "status": "failed", "response": "142", "response_evidence": direct},
            {"name": "middleware_chat_simple_arithmetic", "status": "passed", "response": "42", "response_evidence": middleware},
            {"name": "converted_model_chat_simple_arithmetic", "status": "passed", "response": "42", "response_evidence": native},
        ]
        report = RUNNER.compare_answers(checks)
        row = next(row for row in report["tests"] if row["name"] == "simple_arithmetic")
        self.assertEqual(row["paths"]["ollama_direct"]["response_evidence"]["prompt_eval_count"], 39)
        self.assertEqual(row["paths"]["middleware"]["response_evidence"]["prompt_eval_count"], 326)
        self.assertEqual(row["paths"]["converted_chat_cli"]["response_evidence"]["gpu_q8_matvecs"], 0)
        self.assertIn("not token-ID parity", report["note"])
        self.assertIn("middleware adds packed", report["note"])

    def test_chat_error_evidence_does_not_infer_cause_or_copy_thinking(self) -> None:
        payload = {"message": {"content": "", "thinking": "private reasoning"}, "done_reason": "length", "eval_count": 64}
        exc = RUNNER.ChatResponseError("empty", 200, payload, 0.1)
        evidence = RUNNER.chat_error_evidence(exc)
        self.assertEqual(evidence, {"http_status": 200, "done_reason": "length", "eval_count": 64, "thinking_present": True, "content_present": False})
        self.assertNotIn("private reasoning", json.dumps(evidence))
        self.assertEqual(RUNNER.chat_error_evidence(RuntimeError("timeout")), {})
        self.assertEqual(RUNNER.chat_error_evidence(RUNNER.ChatResponseError("bad", 500, "bad", 1)), {})

    def test_duplicate_and_invalid_model_options_fail_before_run_creation(self) -> None:
        cases = [
            ["--additional-model", "LLAMA3.2:1B"],
            ["--additional-model", "codestral:22b", "--additional-model", "CODESTRAL:22B"],
            ["--additional-model", " codestral:22b"],
            ["--live-model-compile-timeout", "0"],
            ["--live-ollama-context", "0"],
            ["--live-ollama-threads", "-1"],
            ["--live-model-max-tokens", "4097"],
            ["--live-native-ram-budget-mb", "-1"],
        ]
        for args in cases:
            with self.subTest(args=args), mock.patch.object(sys, "argv", ["validator", *args]), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    VALIDATOR.main()
                self.assertEqual(error.exception.code, 2)

    def test_direct_only_collects_baseline_and_marks_nexus_unavailable(self) -> None:
        def chat(base: str, model: str, prompt: str, timeout: float, **kwargs: object) -> tuple[str, dict, float]:
            expected = next(test["expected"] for test in RUNNER.PROMPTS if test["prompt"] == prompt)
            return expected, {"message": {"content": expected}, "prompt_eval_count": 39, "eval_count": 2}, 0.01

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
        self.assertEqual(comparison["tests"][0]["paths"]["ollama_direct"]["response_evidence"]["prompt_eval_count"], 39)
        self.assertEqual(comparison["tests"][0]["paths"]["middleware"]["status"], "not_run")

    def test_missing_native_binaries_does_not_hide_middleware(self) -> None:
        process = mock.Mock()
        process.poll.return_value = None

        def chat(base: str, model: str, prompt: str, timeout: float, **kwargs: object) -> tuple[str, dict, float]:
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

    def test_skip_native_runs_direct_and_middleware_with_requested_options(self) -> None:
        process = mock.Mock()
        process.poll.return_value = None

        def chat(base: str, model: str, prompt: str, timeout: float, **kwargs: object) -> tuple[str, dict, float]:
            expected = next(test["expected"] for test in RUNNER.PROMPTS if test["prompt"] == prompt)
            return expected, {"message": {"content": expected}}, 0.01

        def http(url: str, **kwargs: object) -> tuple[int, dict, float]:
            return (200, {"status": "ok"}, 0.01) if url.endswith("/health") else (200, {"models": [{"name": RUNNER.MODEL_TAG}]}, 0.01)

        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "argv", ["runner", "--output-dir", directory, "--skip-native", "--ollama-context", "4096", "--ollama-threads", "12", "--ollama-think", "off", "--max-tokens", "256", "--no-capture-prompt-token-ids"]))
            stack.enter_context(mock.patch.object(RUNNER, "choose_binary", side_effect=lambda name: Path(name)))
            stack.enter_context(mock.patch.object(RUNNER, "http_json", side_effect=http))
            requests = stack.enter_context(mock.patch.object(RUNNER, "request_chat", side_effect=chat))
            stream = stack.enter_context(mock.patch.object(RUNNER, "request_streaming_chat", return_value=("NEXUS_LIVE_OK_7319", [{"done": True}], 0.01)))
            compiler = stack.enter_context(mock.patch.object(RUNNER, "run_logged", return_value=(0, json.dumps({"kind": "ollama_model", "layer_count": 1, "tensor_count": 1}))))
            stack.enter_context(mock.patch.object(RUNNER, "free_port", return_value=15001))
            stack.enter_context(mock.patch.object(RUNNER.subprocess, "Popen", return_value=process))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            self.assertEqual(RUNNER.main(), 2)
            report = json.loads((Path(directory) / "live-model-validation.json").read_text(encoding="utf-8"))
            request_plan = json.loads((Path(directory) / "chat-request-plan.json").read_text(encoding="utf-8"))
        self.assertEqual(requests.call_count, 2 * len(RUNNER.PROMPTS))
        compiler.assert_called_once()
        self.assertEqual(compiler.call_args.args[0], "nexus-model-inspect")
        expected = {**RUNNER.shared_generation_options(256), "num_ctx": 4096, "num_thread": 12}
        self.assertEqual(expected["repeat_penalty"], 1.0)
        self.assertEqual(expected["top_k"], 40)
        self.assertEqual(expected["top_p"], 0.9)
        for call in [*requests.call_args_list, *stream.call_args_list]:
            self.assertEqual(call.kwargs["options"], expected)
            self.assertIs(call.kwargs["think"], False)
        self.assertEqual(request_plan["exact_marker"]["options"], expected)
        self.assertIs(request_plan["exact_marker"]["think"], False)
        self.assertEqual(report["status"], "blocked")
        self.assertFalse(report["requested_generation"]["capture_native_prompt_token_ids"])
        self.assertEqual(next(c for c in report["checks"] if c["name"] == "native_validation")["status"], "skipped")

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

        def chat(base: str, model: str, prompt: str, timeout: float, **kwargs: object) -> tuple[str, dict, float]:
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
            if name == "nexus-runtime-chat-logical_reasoning":
                return 1, "[nexus-runtime] prompt_token_ids=[9,8]\nerror: unsupported model architecture"
            if name == "nexus-runtime-chat-code_string_result":
                return 0, json.dumps({"text": "cba", "generated_tokens": "not-a-number"})
            text = "42" if "arithmetic" in name else "14" if "python_code_reasoning" in name else "NEXUS_LIVE_OK_7319"
            if name == "nexus-runtime-exact_marker":
                text = "NEXUS_LIVE_OK_7319 (extra explanation)"
            payload = {"text": text, "generated_tokens": 1}
            if "--include-prompt-token-ids" in command:
                payload["prompt_token_ids"] = [1, 2, 3]
            return 0, json.dumps(payload)

        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "argv", ["runner", "--output-dir", directory, "--max-tokens", "128", "--native-ram-budget-mb", "65536"]))
            stack.enter_context(mock.patch.object(RUNNER, "choose_binary", side_effect=lambda name: Path(name)))
            stack.enter_context(mock.patch.object(RUNNER, "http_json", side_effect=http_json))
            chat_mock = stack.enter_context(mock.patch.object(RUNNER, "request_chat", side_effect=chat))
            stack.enter_context(mock.patch.object(RUNNER, "request_streaming_chat", return_value=("NEXUS_LIVE_OK_7319", [{"done": True}], 0.01)))
            stack.enter_context(mock.patch.object(RUNNER, "run_logged", side_effect=logged))
            stack.enter_context(mock.patch.object(RUNNER, "free_port", side_effect=[15001, 15002]))
            popen = stack.enter_context(mock.patch.object(RUNNER.subprocess, "Popen", return_value=process))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            exit_code = RUNNER.main()
            report = json.loads((Path(directory) / "live-model-validation.json").read_text(encoding="utf-8"))
            raw_result = json.loads((Path(directory) / "converted-runtime-exact_marker.json").read_text(encoding="utf-8"))

        self.assertTrue(raw_result["expected_marker_found"])
        self.assertFalse(raw_result["exact_response_match"])
        self.assertEqual(raw_result["result"]["prompt_token_ids"], [1, 2, 3])
        self.assertTrue(report["requested_generation"]["capture_native_prompt_token_ids"])
        statuses = {item["name"]: item["status"] for item in report["checks"]}
        self.assertEqual(exit_code, 1)
        self.assertEqual(statuses["ollama_direct_simple_arithmetic"], "failed")
        self.assertEqual(statuses["middleware_chat_exact_marker"], "passed")
        self.assertEqual(statuses["ollama_model_to_nexus_compile"], "passed")
        self.assertEqual(statuses["converted_model_prompt_exact_marker"], "failed")
        self.assertEqual(statuses["converted_model_chat_exact_marker"], "passed")
        failed = next(c for c in report["checks"] if c["name"] == "converted_model_chat_logical_reasoning")
        self.assertIn("unsupported model architecture", failed["error"])
        self.assertNotIn("[9,8]", failed["error"])
        self.assertEqual(failed["command_log"], "nexus-runtime-chat-logical_reasoning.log")
        malformed = next(c for c in report["checks"] if c["name"] == "converted_model_chat_code_string_result")
        self.assertEqual(malformed["status"], "failed")
        self.assertIn("positive integer", malformed["error"])
        self.assertNotIn("--chat", commands["nexus-runtime-exact_marker"])
        self.assertIn("--chat", commands["nexus-runtime-chat-exact_marker"])
        for command in (commands["nexus-runtime-exact_marker"], commands["nexus-runtime-chat-exact_marker"]):
            self.assertIn("--include-prompt-token-ids", command)
            self.assertEqual(command[command.index("--max-tokens") + 1], "128")
            for flag, value in (("--temp", "0"), ("--seed", "42"), ("--top-k", "40"), ("--top-p", "0.9"), ("--repetition-penalty", "1.0")):
                self.assertEqual(command[command.index(flag) + 1], value)
            self.assertEqual(command[command.index("--ram-budget-mb") + 1], "65536")
        native_calls = [call for call in chat_mock.call_args_list if "15002" in call.args[0]]
        self.assertTrue(native_calls)
        self.assertTrue(all(call.kwargs["options"] == RUNNER.shared_generation_options(128) for call in native_calls))
        self.assertEqual(report["requested_generation"]["native_options"], RUNNER.shared_generation_options(128))
        self.assertEqual(report["requested_generation"]["ollama_options"]["repeat_penalty"], 1.0)
        serve_command = next(call.args[0] for call in popen.call_args_list if "serve" in call.args[0])
        self.assertEqual(serve_command[serve_command.index("--ram-budget-mb") + 1], "65536")
        self.assertEqual(statuses["converted_runtime_http_streaming"], "passed")
        self.assertEqual(report["status"], "failed")


if __name__ == "__main__":
    unittest.main()
