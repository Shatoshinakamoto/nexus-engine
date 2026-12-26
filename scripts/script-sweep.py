#!/usr/bin/env python3
"""scripts/script-sweep.py -- runs every offline-safe script in scripts/ and checks its exit code (TEST TOOLING).

Purpose: one command that proves the scripts in scripts/ still work: each verify-*.py, the checkers, the unit tests, the
Node and Bash scripts with safe arguments, and the failure paths (bad flags must exit non-zero, not do work).
Scripts that need a model, a GPU, the network, an installer or Windows (benchmark-*, live-model-validation,
gpu-kernel-validation, fetch_models fetch, scripts/win/*, scripts/windows/*) are NOT run here; see docs/commands/script-sweep.md.

Inputs: none required. Option --json FILE writes a machine-readable result. Output: one line per script, a summary line;
exit 0 when every case behaved as expected, 1 otherwise.
Trust boundary: runs repository scripts (trusted code under review) as argument lists, never through a shell (CWE-78);
each case has a time limit (CWE-400). Writes only under a temporary folder.
Security: stdin is closed for every child so none can wait for input; output is trimmed to the last lines.
Dependencies: Python 3.9+ standard library; the scripts it runs need Node 22 and (for rsh07) research/weight-compiler/requirements.txt.
"""
import argparse
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def cases(tmp):
    """Yield (label, argv, expected_returncode, timeout_s)."""
    py = sys.executable
    for f in sorted((ROOT / "scripts").glob("verify-*.py")):
        yield (f.name, [py, f"scripts/{f.name}"], 0, 300)
    yield ("docs-tests.py", [py, "scripts/docs-tests.py"], 0, 300)
    yield ("docs-tests.py --help", [py, "scripts/docs-tests.py", "--help"], 0, 30)
    yield ("master-roadmap-check.py", [py, "scripts/master-roadmap-check.py"], 0, 120)
    yield ("master-roadmap-check.py --help", [py, "scripts/master-roadmap-check.py", "--help"], 0, 30)
    yield ("master-roadmap-inventory.py --check", [py, "scripts/master-roadmap-inventory.py", "--check"], 0, 120)
    yield ("unx-parity-status.py --check", [py, "scripts/unx-parity-status.py", "--check"], 0, 120)
    yield ("master-roadmap-evidence.py --check", [py, "scripts/master-roadmap-evidence.py", "--check"], 0, 120)
    yield ("coverage-audit.py --check", [py, "scripts/coverage-audit.py", "--check"], 0, 120)
    yield ("unx-plan-check.py", [py, "scripts/unx-plan-check.py"], 0, 120)
    yield ("unx-plan-check.py (missing folder)", [py, "scripts/unx-plan-check.py", str(Path(tmp) / "nope")], 2, 30)
    yield ("unx-plan-check.py (bad flag)", [py, "scripts/unx-plan-check.py", "--bogus"], 2, 30)
    yield ("test_history_test.py", [py, "scripts/test_history_test.py"], 0, 300)
    yield ("test_cli_golden.py", [py, "scripts/test_cli_golden.py"], 0, 60)
    yield ("history_test.py verify", [py, "scripts/history_test.py", "verify"], 0, 600)
    yield ("qa05-image-reproducibility.py", [py, "scripts/qa05-image-reproducibility.py"], 0, 120)
    yield ("qa11-recipe-reproducibility.py", [py, "scripts/qa11-recipe-reproducibility.py"], 0, 120)
    yield ("p2p-runtime-parity-gate.py", [py, "scripts/p2p-runtime-parity-gate.py"], 0, 120)
    yield ("unx-qa02-evaluate.py", [py, "scripts/unx-qa02-evaluate.py"], 0, 120)
    yield ("advisory-scan.py --offline --no-log", [py, "scripts/advisory-scan.py", "--offline", "--no-log"], 0, 300)
    yield ("build-all.py --dry-run", [py, "scripts/build-all.py", "--dry-run"], 0, 60)
    yield ("build-all.py --skip bogus", [py, "scripts/build-all.py", "--skip", "bogus", "--dry-run"], 2, 60)
    yield ("fetch_models.py list", [py, "scripts/real/fetch_models.py", "list"], 0, 60)
    yield ("unx-fetch-headers.py --dry-run", [py, "scripts/unx-fetch-headers.py", "--dry-run"], 0, 60)
    yield ("unx-gen-github-fixtures.py --dry-run", [py, "scripts/unx-gen-github-fixtures.py", "--dry-run"], 0, 60)
    yield ("conformance-suite.py (dead endpoint)", [py, "scripts/conformance-suite.py", "--base-url", "http://127.0.0.1:9"], 3, 60)
    yield ("benchmark-native.py (missing files)", [py, "scripts/benchmark-native.py", "--runtime", str(Path(tmp) / "x"),
           "--model", str(Path(tmp) / "y"), "--output", str(Path(tmp) / "o.json"), "--prompt", "hi"], 2, 60)
    yield ("gpu-kernel-validation.py (missing runtime)", [py, "scripts/gpu-kernel-validation.py", "--runtime", str(Path(tmp) / "x"),
           "--report", str(Path(tmp) / "g.json")], 1, 60)
    for name in ("run-all.py", "validate-all.py", "benchmark-http.py", "live-model-validation.py", "build-all.py"):
        yield (f"{name} --help", [py, f"scripts/{name}", "--help"], 0, 60)
    yield ("build-gateway-bundle.test.mjs", ["node", "--test", "scripts/build-gateway-bundle.test.mjs"], 0, 300)
    yield ("build-gateway-bundle.mjs (no args)", ["node", "scripts/build-gateway-bundle.mjs"], 1, 30)
    yield ("generate-registry.mjs --check", ["node", "scripts/generate-registry.mjs", "--check"], 0, 60)
    yield ("generate-registry.mjs (bad flag)", ["node", "scripts/generate-registry.mjs", "--bogus"], 2, 60)
    yield ("desktop-sbom.mjs (no args)", ["node", "scripts/desktop-sbom.mjs"], 2, 30)
    yield ("make-executable.cjs (no args)", ["node", "scripts/make-executable.cjs"], 1, 30)
    yield ("release-check.sh --help", ["bash", "scripts/release-check.sh", "--help"], 0, 30)
    yield ("release-check.sh (bad flag)", ["bash", "scripts/release-check.sh", "--bogus"], 2, 30)
    yield ("release-check.sh --tiers (no value)", ["bash", "scripts/release-check.sh", "--tiers"], 2, 30)
    yield ("release-check.sh --tiers x", ["bash", "scripts/release-check.sh", "--tiers", "x"], 2, 30)
    yield ("setup-dev.sh --help", ["bash", "scripts/setup-dev.sh", "--help"], 0, 30)
    yield ("setup-dev.sh (bad flag)", ["bash", "scripts/setup-dev.sh", "--bogus"], 2, 30)
    yield ("run-proxy.sh syntax", ["bash", "-n", "scripts/run-proxy.sh"], 0, 30)
    yield ("gen-container-token.sh syntax", ["bash", "-n", "scripts/gen-container-token.sh"], 0, 30)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", metavar="FILE", help="write the results as JSON")
    ap.add_argument("--only", metavar="TEXT", help="run only cases whose label contains TEXT")
    args = ap.parse_args()
    results, bad = [], 0
    with tempfile.TemporaryDirectory(prefix="script-sweep-") as tmp:
        for label, argv, want, limit in cases(tmp):
            if args.only and args.only not in label:
                continue
            t0 = time.time()
            try:
                # SECURITY: argument list, no shell; stdin closed; time-limited (CWE-78, CWE-400).
                r = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=limit, stdin=subprocess.DEVNULL)
                rc, tail = r.returncode, (r.stdout + r.stderr).strip().splitlines()[-2:]
            except subprocess.TimeoutExpired:
                rc, tail = "timeout", []
            ok = rc == want
            bad += not ok
            print(f"[{'PASS' if ok else 'FAIL'}] {label} (exit {rc}, want {want}, {time.time() - t0:.1f}s)")
            if not ok:
                for line in tail:
                    print("       " + line[:200])
            results.append({"case": label, "argv": argv, "exit": rc, "expected": want, "ok": ok})
    print(f"\n# {len(results) - bad}/{len(results)} cases behaved as expected")
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
