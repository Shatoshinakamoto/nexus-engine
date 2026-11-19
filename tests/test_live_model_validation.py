"""Deterministic checks for live-model validation assertion semantics."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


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


class MarkerAssertionTests(unittest.TestCase):
    def test_numeric_expected_value_requires_complete_number(self) -> None:
        self.assertTrue(RUNNER.marker_present("42", "42"))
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


if __name__ == "__main__":
    unittest.main()
