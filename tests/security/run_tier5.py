#!/usr/bin/env python3
"""Run the distinct Tier 5 adversarial tests and archive evidence.

This starts with MCP Gateway HTTP-boundary tests and Rust proxy authorization
bypass tests. It is a growing subset of Gate H, not the full adversarial matrix.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMMANDS = [
    ("mcp_gateway_http", ["npm", "test", "--workspace", "@nexus-engine/mcp-gateway"]),
    ("rust_proxy_policy", ["cargo", "test", "-p", "nexus-proxy", "tier5_adversarial", "--", "--nocapture"]),
]


def platform_command(command: list[str]) -> list[str]:
    """Run Windows npm.cmd shims through cmd.exe; leave native executables unchanged."""
    if os.name == "nt" and command[0].lower() in {"npm", "npm.cmd"}:
        npm = shutil.which("npm") or shutil.which("npm.cmd") or "npm.cmd"
        return [os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", "call", npm, *command[1:]]
    return command


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=ROOT / "e2e-reports/tier5-adversarial.json")
    args = parser.parse_args()
    started_at = datetime.now(timezone.utc).isoformat()
    results = []
    for name, command in COMMANDS:
        try:
            proc = subprocess.run(
                platform_command(command), cwd=ROOT, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, check=False, encoding="utf-8", errors="replace",
                env={**os.environ, "RUST_BACKTRACE": "full"},
            )
            code = proc.returncode
            status = "passed" if code == 0 else "failed"
            output = proc.stdout
        except OSError as exc:
            code = 127
            status = "blocked"
            output = f"{exc}\n{traceback.format_exc()}"
        results.append({"name": name, "command": command, "status": status,
                        "exit_code": code, "output": output})
        print(f"--- {name}: {status} ---")
        encoding = sys.stdout.encoding or "utf-8"
        sys.stdout.write(output.encode(encoding, errors="replace").decode(encoding, errors="replace"))
        if output and not output.endswith("\n"):
            print()
    overall = "failed" if any(row["status"] == "failed" for row in results) else (
        "blocked" if any(row["status"] == "blocked" for row in results) else "passed"
    )
    report = {
        "suite": "Tier 5 adversarial tests (initial subset; Gate H incomplete)",
        "started_at_utc": started_at,
        "status": overall,
        "results": results,
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Tier 5 {overall}; report: {args.report}")
    return 0 if overall == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
