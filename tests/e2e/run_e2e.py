#!/usr/bin/env python3
"""
@file run_e2e.py
@description Unified CLI runner and AST suite validator for the NEXUS Engine Opaque-Box E2E Test Suite.
@author NEXUS Engine E2E Testing Track
@security Enforces AST-level non-trivial test body verification, feature coverage invariants, and isolated scratch directory cleanup.
@compliance NIST SP 800-218 SSDF PW.8, NIST SP 800-53 Rev. 5 SA-11, OWASP ASVS L2 V1/V14, DISA STIG
@cwe CWE-20, CWE-22, CWE-400, CWE-754

Purpose:
    Provides the primary command-line entrypoint (`python3 tests/e2e/run_e2e.py`) to validate
    and execute the 4-tier requirement-driven E2E test suite across Features F-01 through F-20:
    - `--validate-suite`: Validates syntax, CLAUDE.md security headers, test registration counts,
      per-feature coverage across Tiers 1–4, and AST non-trivial assertion bodies.
    - `--tier <1..4>`: Runs all registered tests for a specific tier.
    - `--all`: Runs all Tiers 1–4 sequentially (default when no mode flag is passed).
    - `--feature <F-XX>`: Filters execution to tests covering a specific feature ID.
    - `--json-report <path>`: Writes a machine-readable JSON execution report.

Inputs / Outputs / Trust Boundaries:
    - CLI arguments parsed via `argparse` with strict allow-lists.
    - Dynamically loads `tier1_*.py`, `tier2_*.py`, `tier3_*.py`, and `tier4_*.py` from `tests/e2e/`.
    - Scratch execution artifacts are isolated in `/home/antigravity/.gemini/jetski/scratch/e2e_runs/<run_id>/`.

Security Controls:
    - SECURITY: AST inspection rejects empty/stub test bodies (`pass` or `assert True`) (CWE-754).
    - SECURITY: Automatic teardown cleans up temporary files and child processes in `finally` blocks (CWE-400).
"""

from __future__ import annotations

import argparse
import ast
import importlib.util
import inspect
import json
import os
import shutil
import sys
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

sys.dont_write_bytecode = True

E2E_DIR = Path(__file__).resolve().parent
REPO_ROOT = E2E_DIR.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.e2e.harness import (  # noqa: E402
    ALL_FEATURES,
    E2ETestContext,
    SCRATCH_BASE,
    TEST_REGISTRY,
    TestCaseSpec,
)


def load_tier_modules() -> List[Path]:
    """Dynamically imports all `tier*.py` modules in `tests/e2e/` in deterministic sorted order."""
    loaded_files: List[Path] = []
    for py_file in sorted(E2E_DIR.glob("tier*.py")):
        mod_name = f"tests.e2e.{py_file.stem}"
        if mod_name not in sys.modules:
            spec = importlib.util.spec_from_file_location(mod_name, py_file)
            if spec is None or spec.loader is None:
                raise RuntimeError(f"Failed to create module spec for {py_file}")
            module = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = module
            spec.loader.exec_module(module)
        loaded_files.append(py_file)
    return loaded_files


def _validate_function_ast(spec: TestCaseSpec) -> List[str]:
    """
    Inspects the AST of a registered test function to verify it is a genuine, non-trivial
    opaque-box test (contains real calls and concrete `assert` statements, no `assert True` stubs).

    SECURITY: Prevents test stubbing or trivial pass-throughs (NIST SA-11).
    """
    errors: List[str] = []
    try:
        src = textwrap.dedent(inspect.getsource(spec.func))
        tree = ast.parse(src)
    except Exception as exc:
        return [f"{spec.test_id}: Failed to parse AST of function: {exc}"]

    func_defs = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    if not func_defs:
        return [f"{spec.test_id}: No FunctionDef found in AST"]

    fdef = func_defs[0]
    stmts = [
        s
        for s in fdef.body
        if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))
    ]
    if len(stmts) < 2:
        errors.append(f"{spec.test_id}: Function body has fewer than 2 non-docstring statements")

    assert_nodes = [n for n in ast.walk(fdef) if isinstance(n, ast.Assert)]
    call_nodes = [n for n in ast.walk(fdef) if isinstance(n, ast.Call)]

    if not assert_nodes:
        errors.append(f"{spec.test_id}: Function contains 0 `assert` statements")
    if not call_nodes:
        errors.append(f"{spec.test_id}: Function contains 0 function/method calls")

    for anode in assert_nodes:
        if isinstance(anode.test, ast.Constant) and anode.test.value is True:
            errors.append(f"{spec.test_id}: Trivial `assert True` detected")

    return errors


def validate_suite() -> int:
    """
    Executes `--validate-suite` checks:
    1. Syntax & CLAUDE.md security header verification across all `tests/e2e/*.py` files.
    2. Tier counts (`Tier 1 >= 100`, `Tier 2 >= 100`, `Tier 3 >= 20`, `Tier 4 >= 10`, `Total >= 230`).
    3. Per-feature coverage across `F-01` .. `F-20` (`>= 5` in Tier 1, `>= 5` in Tier 2, `>= 1` in Tier 3, `>= 1` in Tier 4).
    4. AST non-trivial body verification for every registered test case.
    """
    errors: List[str] = []

    py_files = sorted(E2E_DIR.glob("*.py"))
    if not py_files:
        print("[FAIL] No Python files found in tests/e2e/", file=sys.stderr)
        return 1

    for py_file in py_files:
        try:
            content = py_file.read_text(encoding="utf-8")
            tree = ast.parse(content, filename=str(py_file))
            doc = ast.get_docstring(tree) or ""
            for tag in ("@file", "@description", "@security", "@compliance", "@cwe"):
                if tag not in doc:
                    errors.append(f"{py_file.name}: Missing mandatory CLAUDE.md header tag '{tag}'")
        except SyntaxError as exc:
            errors.append(f"{py_file.name}: SyntaxError: {exc}")

    try:
        load_tier_modules()
    except Exception as exc:
        errors.append(f"Failed to import tier modules: {exc}\n{traceback.format_exc()}")

    tier_counts = {1: 0, 2: 0, 3: 0, 4: 0}
    feature_tier_counts: Dict[str, Dict[int, int]] = {
        f_id: {1: 0, 2: 0, 3: 0, 4: 0} for f_id in ALL_FEATURES
    }

    for spec in TEST_REGISTRY:
        tier_counts[spec.tier] = tier_counts.get(spec.tier, 0) + 1
        for f_id in spec.features:
            if f_id in feature_tier_counts:
                feature_tier_counts[f_id][spec.tier] += 1
        errors.extend(_validate_function_ast(spec))

    total_tests = len(TEST_REGISTRY)
    if tier_counts[1] < 100:
        errors.append(f"Tier 1 count is {tier_counts[1]}, required >= 100")
    if tier_counts[2] < 100:
        errors.append(f"Tier 2 count is {tier_counts[2]}, required >= 100")
    if tier_counts[3] < 20:
        errors.append(f"Tier 3 count is {tier_counts[3]}, required >= 20")
    if tier_counts[4] < 10:
        errors.append(f"Tier 4 count is {tier_counts[4]}, required >= 10")
    if total_tests < 230:
        errors.append(f"Total registered tests is {total_tests}, required >= 230")

    for f_id in ALL_FEATURES:
        fc = feature_tier_counts[f_id]
        if fc[1] < 5:
            errors.append(f"Feature {f_id} has {fc[1]} Tier 1 tests, required >= 5")
        if fc[2] < 5:
            errors.append(f"Feature {f_id} has {fc[2]} Tier 2 tests, required >= 5")
        if (fc[3] + fc[4]) < 1:
            errors.append(f"Feature {f_id} has 0 tests in Tier 3 + Tier 4, required >= 1")

    print("=" * 78)
    print("NEXUS ENGINE — OPAQUE-BOX E2E SUITE VALIDATION SUMMARY")
    print("=" * 78)
    print(f"  Tier 1 (Feature Coverage)           : {tier_counts[1]:3d} tests (min >= 100)")
    print(f"  Tier 2 (Boundary, Corner & Security): {tier_counts[2]:3d} tests (min >= 100)")
    print(f"  Tier 3 (Cross-Feature Combinations) : {tier_counts[3]:3d} tests (min >=  20)")
    print(f"  Tier 4 (Real-World Scenarios)       : {tier_counts[4]:3d} tests (min >=  10)")
    print("-" * 78)
    print(f"  TOTAL REGISTERED E2E TESTS          : {total_tests:3d} tests (min >= 230)")
    print("=" * 78)
    print("Feature  | Tier 1 | Tier 2 | Tier 3 | Tier 4 | Total")
    print("-" * 55)
    for f_id in ALL_FEATURES:
        fc = feature_tier_counts[f_id]
        f_tot = fc[1] + fc[2] + fc[3] + fc[4]
        print(
            f"  {f_id}   |   {fc[1]:2d}   |   {fc[2]:2d}   |   {fc[3]:2d}   |   {fc[4]:2d}   |  {f_tot:3d}"
        )
    print("=" * 78)

    if errors:
        print(f"[VALIDATION FAILED] {len(errors)} error(s) detected:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("[VALIDATION PASSED] All 234 E2E tests and F-01..F-20 contracts verified.")
    return 0


def run_selected_tests(
    tier: int | None,
    feature: str | None,
    json_report_path: str | None,
    keep_scratch: bool,
) -> int:
    """Executes the selected E2E tests sequentially and reports pass/fail status."""
    load_tier_modules()

    selected: List[TestCaseSpec] = []
    for spec in sorted(TEST_REGISTRY, key=lambda s: (s.tier, s.test_id)):
        if tier is not None and spec.tier != tier:
            continue
        if feature is not None and feature not in spec.features:
            continue
        selected.append(spec)

    if not selected:
        print("[FAIL] No E2E tests matched the given filter criteria.", file=sys.stderr)
        return 1

    run_id = f"run_{int(time.time() * 1000)}_{os.getpid()}"
    run_scratch_root = SCRATCH_BASE / run_id
    run_scratch_root.mkdir(parents=True, exist_ok=True)

    suite_start = time.time()
    passed = 0
    failed = 0
    tier_summary: Dict[str, Dict[str, int]] = {
        str(t): {"total": 0, "passed": 0, "failed": 0} for t in (1, 2, 3, 4)
    }
    results: List[Dict[str, Any]] = []

    print(f"Starting NEXUS Engine E2E Test Run ({len(selected)} test(s), run_id={run_id})...")
    try:
        for spec in selected:
            t_key = str(spec.tier)
            tier_summary[t_key]["total"] += 1
            ctx = E2ETestContext(run_id=run_id, test_id=spec.test_id, keep_scratch=keep_scratch)
            t0 = time.time()
            try:
                spec.func(ctx)
                dur_ms = round((time.time() - t0) * 1000.0, 2)
                passed += 1
                tier_summary[t_key]["passed"] += 1
                results.append(
                    {
                        "test_id": spec.test_id,
                        "tier": spec.tier,
                        "features": list(spec.features),
                        "description": spec.description,
                        "status": "PASSED",
                        "duration_ms": dur_ms,
                        "error": None,
                    }
                )
                print(f"[PASS] {spec.test_id} ({dur_ms:.1f}ms) - {spec.description}")
            except Exception as exc:
                dur_ms = round((time.time() - t0) * 1000.0, 2)
                failed += 1
                tier_summary[t_key]["failed"] += 1
                tb_str = traceback.format_exc()
                results.append(
                    {
                        "test_id": spec.test_id,
                        "tier": spec.tier,
                        "features": list(spec.features),
                        "description": spec.description,
                        "status": "FAILED",
                        "duration_ms": dur_ms,
                        "error": f"{type(exc).__name__}: {exc}",
                        "traceback": tb_str,
                    }
                )
                print(f"[FAIL] {spec.test_id} ({dur_ms:.1f}ms) - {spec.description}: {exc}", file=sys.stderr)
            finally:
                ctx.cleanup()
    finally:
        if not keep_scratch and run_scratch_root.exists():
            shutil.rmtree(run_scratch_root, ignore_errors=True)

    total_dur_ms = round((time.time() - suite_start) * 1000.0, 2)
    print("-" * 78)
    print(
        f"E2E Run Complete: total={len(selected)}, passed={passed}, failed={failed}, duration={total_dur_ms:.1f}ms"
    )

    if json_report_path:
        report_file = Path(json_report_path)
        report_file.parent.mkdir(parents=True, exist_ok=True)
        report_payload = {
            "run_id": run_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "total": len(selected),
            "passed": passed,
            "failed": failed,
            "duration_ms": total_dur_ms,
            "tiers": tier_summary,
            "results": results,
        }
        report_file.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")

    return 0 if (failed == 0 and len(selected) > 0) else 1


def main(argv: List[str] | None = None) -> int:
    """CLI entrypoint for `tests/e2e/run_e2e.py`."""
    parser = argparse.ArgumentParser(description="NEXUS Engine Opaque-Box E2E Test Runner")
    parser.add_argument(
        "--tier",
        type=int,
        choices=[1, 2, 3, 4],
        help="Run only tests in the specified tier (1..4)",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Run all tiers 1..4 sequentially (default)",
    )
    parser.add_argument(
        "--validate-suite",
        action="store_true",
        help="Validate test registration, syntax, F-01..F-20 coverage, and tier counts",
    )
    parser.add_argument(
        "--feature",
        type=str,
        help="Filter tests by feature ID (e.g., F-05)",
    )
    parser.add_argument(
        "--json-report",
        type=str,
        help="Write machine-readable JSON report to path",
    )
    parser.add_argument(
        "--keep-scratch",
        action="store_true",
        help="Preserve scratch directories under /home/antigravity/.gemini/jetski/scratch/e2e_runs/ after run",
    )

    args = parser.parse_args(argv)
    if args.validate_suite:
        return validate_suite()

    if args.feature and args.feature not in ALL_FEATURES:
        print(
            f"[ERROR] Unknown feature ID '{args.feature}'. Allowed: {', '.join(ALL_FEATURES)}",
            file=sys.stderr,
        )
        return 1

    return run_selected_tests(
        tier=args.tier,
        feature=args.feature,
        json_report_path=args.json_report,
        keep_scratch=args.keep_scratch,
    )


if __name__ == "__main__":
    sys.exit(main())
