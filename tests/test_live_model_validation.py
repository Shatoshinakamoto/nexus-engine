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
                "42" if "19 + 23" in prompt else "NEXUS_LIVE_OK_7319"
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
            text = "42" if "arithmetic" in name else "NEXUS_LIVE_OK_7319"
            if name == "nexus-runtime-exact_marker":
                text = "raw prompt failed"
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
