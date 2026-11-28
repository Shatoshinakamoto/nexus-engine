"""tests/real/runtime/rr_common.py -- shared helpers for the real-run runtime tests (RR-W1).

Resolves service binaries with the platform suffix (`.exe` on Windows; before, every real test silently skipped there
because the file `nexus-runtime` does not exist) and decides whether a missing prerequisite skips or fails.
A run that is EXPECTED to exercise the real models (`NEXUS_REAL_REQUIRE=1`) must fail, not skip: a silent skip would
read as a pass in a result summary (NIST SA-11, CLAUDE.md section 9: no pass without evidence).
Tests are started with `python3 -I`, so they import this file by putting their own folder on `sys.path` first.
"""
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BIN = Path(os.environ.get("NEXUS_BIN_DIR", ROOT / "target/release"))
MODELS = Path(os.environ.get("NEXUS_REAL_MODELS", Path.home() / ".cache/nexus-real-models"))
STRICT = os.environ.get("NEXUS_REAL_REQUIRE", "").lower() in ("1", "true", "yes")


def exe(name: str) -> Path:
    """Path of a built service binary, with `.exe` appended on Windows."""
    return BIN / (name + (".exe" if sys.platform == "win32" else ""))


def absent(message: str) -> Exception:
    """The exception to raise for a missing binary or model: a skip normally, a failure when the run requires it."""
    if STRICT:
        return AssertionError(f"required prerequisite missing (NEXUS_REAL_REQUIRE=1): {message}")
    return unittest.SkipTest(message)


def need_binaries(*names: str) -> None:
    for n in names:
        if not exe(n).exists():
            raise absent(f"binary {exe(n)} missing; run cargo build --release -p nexus-runtime -p nexus-proxy -p nexus-ollama")
