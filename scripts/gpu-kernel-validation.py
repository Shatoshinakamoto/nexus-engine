#!/usr/bin/env python3
"""Bounded wrapper around the opt-in native GPU kernel diagnostic."""
from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
from pathlib import Path
from typing import Any


def run(runtime: Path, timeout: int) -> dict[str, Any]:
    report: dict[str, Any] = {"status": "failed", "note": "Small standalone GPU kernel test, not GPU model inference or multi-GPU parallelism."}
    try:
        result = subprocess.run([str(runtime), "gpu-test"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        report["error"] = f"GPU diagnostic timed out after {timeout} seconds"
        return report
    except OSError as exc:
        report["error"] = str(exc)
        return report
    report["exit_code"] = result.returncode
    report["stderr"] = result.stderr[-8000:]
    try:
        diagnostic = json.loads(result.stdout)
        adapters = diagnostic["adapters"]
        status = diagnostic["status"]
        if diagnostic.get("schema_version") != 2:
            raise ValueError("runtime lacks the current ternary and Q8 diagnostic; rebuild it")
        if not isinstance(adapters, list) or any(not isinstance(row, dict) or row.get("status") not in {"passed", "failed", "skipped_software_or_unknown"} for row in adapters):
            raise ValueError("invalid adapter results")
        for row in adapters:
            if row["status"] == "passed":
                for key in ("max_abs_error", "q8_max_abs_error"):
                    value = row.get(key)
                    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
                        raise ValueError(f"passed adapter lacks valid {key}")
        passed = any(row["status"] == "passed" for row in adapters)
        failed = any(row["status"] == "failed" for row in adapters)
        report["diagnostic"] = diagnostic
        if status == "passed" and result.returncode == 0 and passed and not failed:
            report["status"] = "passed"
        elif status == "no_hardware_compute_tested" and result.returncode != 0 and not passed and not failed:
            report["status"] = "blocked"
            report["reason"] = "No usable hardware-class compute adapter was tested."
        else:
            report["error"] = "GPU diagnostic failed or returned inconsistent results."
    except (ValueError, TypeError, KeyError) as exc:
        report["error"] = f"Invalid GPU diagnostic output: {exc}"
        report["stdout_tail"] = result.stdout[-8000:]
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("timeout must be positive")
    if args.report.resolve() == args.runtime.resolve():
        parser.error("report must not overwrite runtime")
    report = run(args.runtime, args.timeout)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return {"passed": 0, "failed": 1, "blocked": 2}[report["status"]]


if __name__ == "__main__":
    sys.exit(main())
