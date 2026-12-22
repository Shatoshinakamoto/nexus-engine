#!/usr/bin/env python3
"""NTI-44 real-model porting eval: NEXUS coder models as fast-anything's porting agent, scored like LiveCodeBench.

File: scripts/research/nti44_porting_eval.py
Purpose: docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md row NTI-44 (owner rule 2026-12-12: LiveCodeBench-style scoring is
    the main method for model tests). Each "problem" is one example app from the pinned fast-anything fork
    (third_party/fast-anything/examples, MIT OR Apache-2.0 by EL4CTEO). For each app the harness scans it, takes the
    top function fast-anything ranks worth porting, and asks the agent for a Rust port. The hidden tests are
    fast-anything's own verify: build the port and replay every recorded real call plus generated edge cases against
    the original. pass@1 = share of apps whose FIRST attempt (``--attempts 1``) passed verify, exactly as
    LiveCodeBench counts a problem solved when its single sample passes all hidden tests. ``--attempts k`` reports
    "solved within k tries with verify feedback" (not pass@k from independent samples; named so in the output).
    Agents: ``nexus`` (the NEXUS terminal agent against an OpenAI-compatible endpoint, normally native
    ``nexus-runtime serve``) or ``reference`` (a MOCK scripted model that pastes upstream's reference port: the ceiling
    that shows the app is solvable on this machine, never a model score).
Inputs: example names (allow-listed below), program paths (absolute), an endpoint on loopback, a model name.
Outputs: <out>/results.jsonl (one line per app), <out>/summary.json and <out>/summary.md; per-app folders with the
    port crate sources and agent logs (recorded calls are deleted: they are workload data, CWE-200).
Security: apps are copied into a fresh mktemp folder (never run inside the checkout); every program runs as an
    argument list, no shell (CWE-78); the endpoint must be loopback (CWE-918); the reference mock binds 127.0.0.1 only;
    environment is reduced to PATH/HOME/locale/toolchain variables, no keys (CWE-526); per-step time limits (CWE-400).
Dependencies: Python 3.10+ standard library; fast-anything and nexus built from this repository; the app toolchains.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
EXAMPLES = REPO / "third_party" / "fast-anything" / "examples"

# Allow-list: example folder -> (how the app runs, crate file the port goes in). Commands from each example's header.
APPS: dict[str, tuple[list[str], str]] = {
    "fuzzy-dedupe": (["python3", "app.py"], "src/lib.rs"),
    "fuzzy-dedupe-ts": (["node", "app.ts"], "src/lib.rs"),
    "fuzzy-dedupe-go": (["go", "run", "."], "src/port.rs"),
    "fuzzy-dedupe-php": (["php", "app.php"], "src/port.rs"),
    "fuzzy-dedupe-rb": (["ruby", "app.rb"], "src/port.rs"),
    "fuzzy-dedupe-java": (["java", "App.java"], "src/port.rs"),
    "fuzzy-dedupe-cpp": (["g++", "-O2", "-std=c++17", "main.cpp", "fuzzy.cpp", "-o", "dedupe"], "src/port.rs"),
    "mandelbrot-c": (["gcc", "-O2", "-ffp-contract=off", "main.c", "mandelbrot.c", "-o", "mandelbrot"], "src/port.rs"),
    "fuzzy-dedupe-cs": (["dotnet", "run", "-c", "Release"], "src/port.rs"),
    "fuzzy-dedupe-r": (["Rscript", "app.R"], "src/port.rs"),
    "fuzzy-dedupe-ps": (["pwsh", "app.ps1"], "src/port.rs"),
    "fuzzy-dedupe-kt": (["gradle", "run"], "src/port.rs"),
    "fuzzy-dedupe-java-build": (["mvn", "-q", "compile", "exec:java"], "src/port.rs"),
}
ENV_KEEP = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "CARGO_HOME", "RUSTUP_HOME", "GOPATH", "GOCACHE", "GOMODCACHE",
            "JAVA_HOME", "JAVA_TOOL_OPTIONS", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE",
            "CARGO_HTTP_CAINFO", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE",
            # Windows Node ports: napi-build wants libnode.dll on windows-gnu, which official Node lacks; set
            # RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-msvc so cargo builds for msvc (NTI-PC-4, 2026-12-20).
            "RUSTUP_TOOLCHAIN")


# Windows only (NTI-PC-4 finding, 2026-12-20): without SYSTEMROOT a child cannot start Winsock (Python WinError 10106,
# so the mock never started; Node opens no sockets either. The TypeScript failure was a different cause: see RUSTUP_TOOLCHAIN above).
# These hold paths and system directories only, never credentials. Names are compared case-insensitively because
# Windows environment names are.
ENV_KEEP_WINDOWS = ("SYSTEMROOT", "WINDIR", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PATHEXT", "COMSPEC", "TEMP",
                    "TMP", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "DOTNET_CLI_HOME")


def env() -> dict[str, str]:
    """The reduced environment for every child (no API keys; proxy and CA settings kept so cargo can fetch crates)."""
    keep = ENV_KEEP + (ENV_KEEP_WINDOWS if os.name == "nt" else ())
    wanted = {k.upper() for k in keep} if os.name == "nt" else set(keep)
    return {k: v for k, v in os.environ.items() if (k.upper() if os.name == "nt" else k) in wanted}


def run(argv: list[str], cwd: Path, timeout: int, extra_env: dict[str, str] | None = None) -> tuple[int | None, str, str, float]:
    """Runs argv (no shell) and returns (exit code or None on timeout, stdout, stderr, seconds)."""
    t = time.monotonic()
    e = env()
    if extra_env:
        e.update(extra_env)
    try:
        p = subprocess.run(argv, cwd=cwd, env=e, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                           errors="replace", timeout=timeout, check=False)
        return p.returncode, p.stdout, p.stderr, time.monotonic() - t
    except subprocess.TimeoutExpired as x:
        return None, (x.stdout or b"").decode("utf-8", "replace") if isinstance(x.stdout, bytes) else (x.stdout or ""), "timeout", time.monotonic() - t


def loopback(url: str) -> bool:
    """True for http://127.0.0.1:PORT or http://localhost:PORT (CWE-918)."""
    u = urllib.parse.urlparse(url)
    return u.scheme == "http" and u.hostname in ("127.0.0.1", "localhost") and u.port is not None


def start_reference_mock(ref: Path, target: str, work: Path) -> tuple[subprocess.Popen, str]:
    """Starts the scripted reference model (MOCK) on loopback and returns (process, endpoint)."""
    port_file = work / "mock-port"
    proc = subprocess.Popen([sys.executable, "-I", str(REPO / "scripts/research/scripted_reference_model.py"), str(ref),
                             str(port_file), str(work / "mock-log.json"), target], env=env())
    for _ in range(100):
        if port_file.exists() and port_file.read_text().strip():
            return proc, f"http://127.0.0.1:{port_file.read_text().strip()}"
        time.sleep(0.1)
    proc.kill()
    raise RuntimeError("the reference mock did not start")


def one_app(name: str, a: argparse.Namespace, out: Path) -> dict:
    """Scans, ports and verifies one example app; returns its result row."""
    cmd, target = APPS[name]
    row: dict = {"app": name, "agent": a.agent, "model": a.model if a.agent == "nexus" else "MOCK-reference",
                 "attempts": a.attempts, "status": "error"}
    if shutil.which(cmd[0]) is None:
        row.update(status="skipped", reason=f"{cmd[0]} is not installed here")
        return row
    work = Path(tempfile.mkdtemp(prefix=f"nti44-{name}-"))
    mock = None
    try:
        app = work / "app"
        shutil.copytree(EXAMPLES / name, app, ignore=shutil.ignore_patterns("reference"))
        code, so, se, secs = run([a.fast_anything, "--json", "scan", "--", *cmd], app, a.scan_timeout)
        row["scan_seconds"] = round(secs, 1)
        if code != 0:
            row.update(status="scan-failed", reason=se.strip().splitlines()[-1:] or ["?"])
            return row
        hot = [h for h in json.loads(so).get("hotspots", []) if h.get("worth_porting")]
        if not hot:
            row.update(status="nothing-worth-porting")
            return row
        fid = max(hot, key=lambda h: h.get("share") or 0)["id"]
        row["function"] = fid
        if a.agent == "reference":
            ref = next((EXAMPLES / name / "reference").glob("*.rs"))
            mock, endpoint = start_reference_mock(ref, target, work)
            model = "mock-scripted-reference"
        else:
            endpoint, model = a.endpoint, a.model
        agent = f"{a.nexus} --endpoint {endpoint} --model {model} --mode auto-edit --no-save -"
        if a.agent_check:
            # Optional arm: the agent's own `--check` (argv JSON, no shell, run in the nexus sandbox, no network)
            # sends compiler output back to the model before it may finish. fast-anything splits --agent on
            # whitespace, so the JSON is compact and refused if it holds spaces (validated in main()).
            agent = agent[:-2] + f" --check {a.agent_check} -"
            row["agent_check"] = a.agent_check
        code, so, se, secs = run([a.fast_anything, "--json", "port", fid, "--agent", agent, "--attempts", str(a.attempts)],
                                 app, a.port_timeout)
        row["port_seconds"] = round(secs, 1)
        try:
            ans = json.loads(so) if so.strip() else {}
        except json.JSONDecodeError:
            ans = {}
        v = ans.get("verify") or {}
        row.update(verified=bool(v.get("ok")), total=v.get("total"), failed=v.get("failed"),
                   speedup=(v.get("micro") or {}).get("speedup"), exit=code)
        row["status"] = "pass" if row["verified"] else ("timeout" if code is None else "fail")
        if not row["verified"]:
            row["reason"] = (se.strip().splitlines() or ["?"])[-1][:300]
        # Keep the port sources and the agent log as evidence; drop recorded calls (workload data, CWE-200).
        keep = out / "apps" / name
        crates = app / ".fast" / "ports"
        if crates.is_dir():
            for crate in crates.iterdir():
                for rel in ("src", "Cargo.toml", "agent.log", "TASK.md"):
                    s = crate / rel
                    d = keep / crate.name / rel
                    d.parent.mkdir(parents=True, exist_ok=True)
                    if s.is_dir():
                        shutil.copytree(s, d, dirs_exist_ok=True)
                    elif s.is_file():
                        shutil.copy2(s, d)
        return row
    finally:
        if mock:
            mock.kill()
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--apps", default="all", help="comma list from: " + ",".join(APPS))
    ap.add_argument("--agent", choices=["nexus", "reference"], required=True)
    ap.add_argument("--fast-anything", required=True)
    ap.add_argument("--nexus", required=True)
    ap.add_argument("--endpoint", default="http://127.0.0.1:11436")
    ap.add_argument("--model", default="")
    ap.add_argument("--attempts", type=int, default=1, choices=range(1, 6))
    ap.add_argument("--scan-timeout", type=int, default=900)
    ap.add_argument("--port-timeout", type=int, default=3600)
    ap.add_argument("--out", required=True)
    ap.add_argument("--agent-check", default="",
                    help='compact JSON argv for the agent\'s --check, e.g. ["cargo","check","--offline"] (nexus only)')
    a = ap.parse_args()
    for p in (a.fast_anything, a.nexus):
        # SECURITY: absolute program paths only (CWE-426).
        if not (os.path.isabs(p) and os.path.isfile(p)):
            ap.error(f"{p} must be an absolute path to a file")
    if a.agent == "nexus" and (not loopback(a.endpoint) or not a.model or any(c.isspace() for c in a.model)):
        ap.error("--agent nexus needs a loopback --endpoint and a --model without spaces")
    if a.agent_check:
        # SECURITY: allow-list the check: a JSON array of plain tokens, no whitespace (fast-anything splits the agent
        # string on whitespace) and no shell metacharacters; nexus runs it as argv, never through a shell (CWE-78).
        try:
            chk = json.loads(a.agent_check)
        except ValueError:
            ap.error("--agent-check must be a JSON array")
        if (a.agent != "nexus" or not isinstance(chk, list) or not chk or len(chk) > 16
                or not all(isinstance(x, str) and re.fullmatch(r"[A-Za-z0-9_./=+:-]{1,64}", x) for x in chk)):
            ap.error("--agent-check: nexus agent only; JSON array of 1..16 plain tokens")
        a.agent_check = json.dumps(chk, separators=(",", ":"))
    names = list(APPS) if a.apps == "all" else a.apps.split(",")
    for n in names:
        if n not in APPS:
            ap.error(f"unknown app {n}")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    with open(out / "results.jsonl", "a", encoding="utf-8") as f:
        for n in names:
            r = one_app(n, a, out)
            rows.append(r)
            f.write(json.dumps(r) + "\n")
            f.flush()
            print(json.dumps(r), flush=True)
    scored = [r for r in rows if r["status"] not in ("skipped", "scan-failed", "nothing-worth-porting")]
    passed = sum(1 for r in scored if r["status"] == "pass")
    label = "pass@1" if a.attempts == 1 else f"solved within {a.attempts} tries (verify feedback)"
    summary = {"agent": a.agent, "model": rows[0]["model"] if rows else None, "metric": label,
               "scored": len(scored), "passed": passed, "score": round(passed / len(scored), 4) if scored else None,
               "skipped": [r["app"] for r in rows if r["status"] in ("skipped", "scan-failed", "nothing-worth-porting")]}
    (out / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    lines = [f"# NTI-44 porting eval: {summary['model']} ({a.agent})", "", f"{label}: {passed}/{len(scored)}", "",
             "| app | function | status | verify | speedup/call | scan s | port s |", "|---|---|---|---|---|---|---|"]
    for r in rows:
        verify_cell = "" if r.get("total") is None else f"{(r.get('total') or 0) - (r.get('failed') or 0)}/{r.get('total')}"
        speedup_cell = "" if not r.get("speedup") else round(r["speedup"], 1)
        lines.append(
            f"| {r['app']} | {r.get('function', '')} | {r['status']} | "
            f"{verify_cell} | {speedup_cell} | {r.get('scan_seconds', '')} | {r.get('port_seconds', '')} |"
        )
    (out / "summary.md").write_text("\n".join(lines) + "\n")
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
