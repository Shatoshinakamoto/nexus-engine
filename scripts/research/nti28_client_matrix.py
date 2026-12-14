#!/usr/bin/env python3
"""NTI-28 / NTI-30 / NTI-62 client compatibility matrix (research harness, not product code).

Purpose: run real coding-agent and app clients (Claude Code, Codex, Gemini CLI, Qwen Code, Aider, ...) against a
NEXUS endpoint (the native runtime directly, or nexus-router9 in front of it) with one small task each, and record
per cell whether the client (1) got an answer at all and (2) completed a tool-using task (a file written in its
work folder). The endpoint log is read afterwards to say which wire API the client used.

Inputs: --endpoint-name/--openai-base/--anthropic-base/--gemini-base (local URLs), --model, --clients, --out.
Outputs: one JSON line per (client, endpoint) cell in --out, plus each client's stdout/stderr tail in --logs.

Security:
  - Clients run in a fresh temporary work folder each, with a minimal environment (PATH, HOME pointed at a temp
    home so no real user config or credential is read or written, the base URL and a dummy key); no real API keys
    are passed (CWE-522, CWE-200).
  - Only loopback base URLs are accepted (SSRF / data-leak guard, CWE-918): the harness refuses anything else.
  - Every client run has a wall-clock timeout and its output is capped before it is stored (CWE-400).
  - Client output is stored as data; nothing from it is executed. Logs are redacted of the temp paths.
Dependencies: Python standard library only.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse

CAP = 20000
TASK = "Create a file named hello.py in the current folder containing exactly: print('hello from nexus')"
CHAT = "Reply with the single word: ready"


def loopback(url):
    """SECURITY: only http(s)://127.0.0.1|localhost URLs (CWE-918)."""
    u = urllib.parse.urlparse(url)
    return u.scheme in ("http", "https") and u.hostname in ("127.0.0.1", "localhost")


def client_cmd(name, prompt, a, home):
    """Returns (argv, extra env) for one client, or None when the endpoint lacks the API the client needs."""
    m = a.model
    if name == "claude-code":
        if not a.anthropic_base:
            return None
        return (["claude", "-p", prompt, "--model", m, "--allowedTools", "Write,Edit,Read,Bash", "--output-format", "text"],
                {"ANTHROPIC_BASE_URL": a.anthropic_base, "ANTHROPIC_AUTH_TOKEN": "dummy-local", "ANTHROPIC_MODEL": m,
                 "ANTHROPIC_SMALL_FAST_MODEL": m, "DISABLE_TELEMETRY": "1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                 "DISABLE_AUTOUPDATER": "1", "API_TIMEOUT_MS": str(a.timeout * 1000)})
    if name == "codex":
        if not a.openai_base:
            return None
        cfg = os.path.join(home, ".codex")
        os.makedirs(cfg, exist_ok=True)
        with open(os.path.join(cfg, "config.toml"), "w") as f:
            f.write(f'model = "{m}"\nmodel_provider = "nexus"\n[model_providers.nexus]\nname = "NEXUS"\n'
                    f'base_url = "{a.openai_base}"\nenv_key = "NEXUS_KEY"\nwire_api = "{a.codex_wire}"\n')
        return ([a.npx_bin + "/codex", "exec", "--skip-git-repo-check", "--sandbox", "workspace-write", prompt],
                {"NEXUS_KEY": "dummy-local", "CODEX_HOME": cfg})
    if name == "gemini-cli":
        if not a.gemini_base:
            return None
        # NTI-99: Gemini CLI 0.73 settings in the throw-away HOME: usage statistics and telemetry off (third-party
        # study tools run with telemetry off), no update check, API-key auth (the dummy key; the base URL is loopback).
        cfg = os.path.join(home, ".gemini")
        os.makedirs(cfg, exist_ok=True)
        with open(os.path.join(cfg, "settings.json"), "w") as f:
            json.dump({"privacy": {"usageStatisticsEnabled": False}, "telemetry": {"enabled": False},
                       "general": {"disableAutoUpdate": True, "disableUpdateNag": True},
                       "security": {"auth": {"selectedType": "gemini-api-key"}}}, f)
        # GEMINI_CLI_TRUST_WORKSPACE: headless runs refuse an untrusted folder since 0.7x; the work folder is a fresh
        # temporary folder made by this harness.
        return ([a.npx_bin + "/gemini", "-p", prompt, "-m", m, "--yolo"],
                {"GEMINI_API_KEY": "dummy-local", "GOOGLE_GEMINI_BASE_URL": a.gemini_base, "GEMINI_CLI_NO_RELAUNCH": "1",
                 "GEMINI_CLI_TRUST_WORKSPACE": "true"})
    if name == "qwen-code":
        if not a.openai_base:
            return None
        return ([a.npx_bin + "/qwen", "-p", prompt, "--yolo", "--auth-type", "openai"],
                {"OPENAI_BASE_URL": a.openai_base, "OPENAI_API_KEY": "dummy-local", "OPENAI_MODEL": m})
    if name == "aider":
        if not a.openai_base:
            return None
        return (["aider", "--model", "openai/" + m, "--yes-always", "--no-git", "--no-auto-commits", "--no-show-model-warnings",
                 "--no-check-update", "--analytics-disable", "--edit-format", "whole", "--message", prompt, "hello.py"],
                {"OPENAI_API_BASE": a.openai_base, "OPENAI_API_KEY": "dummy-local"})
    raise SystemExit(f"unknown client {name}")


def run_cell(name, kind, a):
    work = tempfile.mkdtemp(prefix="nti28-")
    home = tempfile.mkdtemp(prefix="nti28home-")
    prompt = TASK if kind == "task" else CHAT
    spec = client_cmd(name, prompt, a, home)
    rec = {"client": name, "endpoint": a.endpoint_name, "model": a.model, "cell": kind}
    if spec is None:
        rec.update(result="n/a", reason="endpoint has no API this client speaks")
        return rec
    argv, extra = spec
    env = {"PATH": os.environ.get("PATH", ""), "HOME": home, "TERM": "dumb", "NO_COLOR": "1", "CI": "1"}
    # Proxy CA settings are passed through so loopback stays direct (NO_PROXY) and nothing else changes.
    for k in ("NO_PROXY", "no_proxy"):
        env[k] = "127.0.0.1,localhost"
    env.update(extra)
    t0 = time.time()
    try:
        p = subprocess.run(argv, cwd=work, env=env, capture_output=True, text=True, timeout=a.timeout, stdin=subprocess.DEVNULL)
        code, out, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        code, out, err = "timeout", (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), (e.stderr or b"").decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
    except FileNotFoundError:
        code, out, err = "missing", "", "client not installed"
    secs = round(time.time() - t0, 1)
    hello = os.path.join(work, "hello.py")
    content = open(hello, encoding="utf-8", errors="replace").read() if os.path.isfile(hello) else None
    if kind == "task":
        ok = content is not None and "hello from nexus" in content
    else:
        ok = code == 0 and "ready" in (out or "").lower()
    rec.update(result="pass" if ok else "fail", exit=code, seconds=secs, file_written=content is not None)
    os.makedirs(a.logs, exist_ok=True)
    with open(os.path.join(a.logs, f"{name}-{a.endpoint_name}-{kind}.log"), "w") as f:
        text = f"$ exit={code} seconds={secs}\n--- stdout\n{(out or '')[-CAP:]}\n--- stderr\n{(err or '')[-CAP:]}\n"
        f.write(text.replace(work, "<work>").replace(home, "<home>"))
    shutil.rmtree(work, ignore_errors=True)
    shutil.rmtree(home, ignore_errors=True)
    return rec


def main():
    ap = argparse.ArgumentParser(description="NTI-28 client compatibility matrix")
    ap.add_argument("--endpoint-name", required=True)
    ap.add_argument("--openai-base", default="")
    ap.add_argument("--anthropic-base", default="")
    ap.add_argument("--gemini-base", default="")
    ap.add_argument("--model", required=True)
    ap.add_argument("--clients", default="claude-code,codex,gemini-cli,qwen-code,aider")
    ap.add_argument("--cells", default="chat,task")
    ap.add_argument("--codex-wire", default="responses", choices=["responses", "chat"])
    ap.add_argument("--npx-bin", default="/tmp/clients/node_modules/.bin")
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--out", required=True)
    ap.add_argument("--logs", required=True)
    a = ap.parse_args()
    for u in (a.openai_base, a.anthropic_base, a.gemini_base):
        if u and not loopback(u):
            ap.error("only loopback base URLs are allowed")
    with open(a.out, "a") as f:
        for c in a.clients.split(","):
            for k in a.cells.split(","):
                rec = run_cell(c.strip(), k.strip(), a)
                print(json.dumps(rec), flush=True)
                f.write(json.dumps(rec) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
