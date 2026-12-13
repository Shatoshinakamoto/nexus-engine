#!/usr/bin/env python3
"""NTI-6 code-graph study: tokens and tool calls a code-navigation answer costs with plain grep/read, NEXUS's EMB-3
code graph (`nexus-embodb mcp`), TokenSave and Serena (research helper, not product code).

Purpose: plan row NTI-6 asks which code-graph tool lets an agent answer navigation questions (where is X defined,
who calls X, what does type T hold) with the fewest tokens, and which missing pieces EMB-3 should get. Each arm runs a
fixed, scripted policy a competent agent would follow with that arm's tools (no model in the loop, so runs are
repeatable); a question counts as solved when every expected fact appears in the tool output the arm produced.
Tokens are characters / 4 of all tool output (the same estimate for every arm; NTI-73 measured it 3-30% low).

Inputs: a questions JSON file (trusted, written for this study) and a project folder (a copy of
crates/nexus-router9/src). Outputs: one JSON line per (arm, question) and a summary table on stdout.

Security:
  - Every tool runs on a local copy with no network use by NEXUS code; third-party servers are started with their
    telemetry switched off (TOKENSAVE_TELEMETRY=off, DO_NOT_TRACK=1, Serena dashboard/GUI off) per plan row NTI-59.
  - Subprocesses get an argument list (no shell, CWE-78) and a minimal environment; MCP replies are size-capped
    (4 MiB per line) and every call has a timeout (CWE-400).
  - Tool output is treated as data: it is only searched for the expected facts and counted, never executed.
Dependencies: Python standard library; rg (ripgrep) for the grep arm; the tool binaries given on the command line.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

MAX_LINE = 4 * 1024 * 1024


class Mcp:
    """Minimal MCP stdio client: initialize, tools/list, tools/call (JSON-RPC 2.0, one JSON object per line)."""

    def __init__(self, argv, env=None, cwd=None, init_timeout=600):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  env=env, cwd=cwd, text=True, bufsize=1)
        self.n = 0
        self.call_raw("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                     "clientInfo": {"name": "nti6-study", "version": "1"}}, init_timeout)
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        self.p.stdin.flush()

    def call_raw(self, method, params, timeout=300):
        self.n += 1
        rid = self.n
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}) + "\n")
        self.p.stdin.flush()
        t0 = time.time()
        while time.time() - t0 < timeout:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError("server closed")
            if len(line) > MAX_LINE:
                raise RuntimeError("reply too large")
            try:
                msg = json.loads(line)
            except ValueError:
                continue  # a server log line on stdout; skip
            if msg.get("id") == rid:
                if "error" in msg:
                    return {"error": msg["error"]}
                return msg.get("result", {})
        raise TimeoutError(method)

    def tools(self):
        return [t["name"] for t in self.call_raw("tools/list", {}).get("tools", [])]

    def call(self, name, args, timeout=300):
        r = self.call_raw("tools/call", {"name": name, "arguments": args}, timeout)
        if "error" in r:
            return json.dumps(r["error"])
        parts = r.get("content") or []
        text = "\n".join(p.get("text", "") for p in parts if isinstance(p, dict))
        if not text and "structuredContent" in r:
            text = json.dumps(r["structuredContent"])
        return text

    def close(self):
        try:
            self.p.stdin.close()
            self.p.terminate()
            self.p.wait(timeout=10)
        except Exception:  # noqa: BLE001 - best effort shutdown
            self.p.kill()


# ------------------------------------------------------------------------------------------------ arms
def run_cmd(argv, cwd):
    return subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=120).stdout


def lines_of(root, rel, a, b):
    with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
        ls = f.read().splitlines()
    a = max(1, a)
    return "\n".join(f"{i}: {ls[i - 1]}" for i in range(a, min(len(ls), b) + 1))


class GrepArm:
    """Plain search + read, as an agent without a code graph does it: rg for the name, then read around hits."""
    name = "grep-read"

    def __init__(self, root):
        self.root = root

    def ask(self, q):
        out = []
        kind, sym = q["kind"], q["symbol"]
        if kind in ("definition", "type"):
            pat = r"(fn|struct|enum|trait|type) " + re.escape(sym) + r"\b"
            hits = run_cmd(["rg", "-n", pat, "src"], self.root)
            out.append(hits)
            for h in hits.splitlines()[:2]:
                path, ln = h.split(":")[0], int(h.split(":")[1])
                # Read the item: a type or signature usually fits in 30 lines.
                out.append(lines_of(self.root, path, ln, ln + 30))
        elif kind == "callers":
            hits = run_cmd(["rg", "-n", r"\b" + re.escape(sym) + r"\(", "src"], self.root)
            out.append(hits)
            for h in hits.splitlines()[:12]:
                path, ln = h.split(":")[0], int(h.split(":")[1])
                if re.search(r"fn " + re.escape(sym) + r"\b", h):
                    continue
                # To name the caller the agent reads upward until it sees the enclosing `fn`: first 40 lines,
                # then 80 more at a time (at most 200), as an agent paging upward would.
                lo = ln
                for step in (40, 80, 80):
                    chunk = lines_of(self.root, path, lo - step, lo - 1 if lo != ln else ln)
                    out.append(chunk)
                    lo -= step
                    if re.search(r"^\d+:\s*(pub(\([a-z]+\))? )?(async )?fn ", chunk, re.M) or lo <= 1:
                        break
        elif kind == "outline":
            out.append(run_cmd(["rg", "-n", r"^\s*(pub(\([a-z]+\))? )?(async )?(fn|struct|enum|impl|trait) ",
                                "src/" + q["file"]], self.root))
        elif kind == "route":
            out.append(run_cmd(["rg", "-n", re.escape(sym), "src"], self.root))
        return out


class Emb3Arm:
    """NEXUS EMB-3 code graph over MCP: code_find / code_read / code_refs / code_outline."""
    name = "emb3"

    def __init__(self, root, binary, use_callers=False):
        self.root = root
        self.use_callers = use_callers
        self.name = "emb3-callers" if use_callers else "emb3"
        self.m = Mcp([binary, "mcp", "--code-root", root], env={"PATH": "/usr/bin:/bin"})

    def ask(self, q):
        out = []
        kind, sym = q["kind"], q["symbol"]
        if kind in ("definition", "type"):
            r = self.m.call("code_find", {"name": sym, "limit": 5})
            out.append(r)
            for h in re.findall(r'"handle"\s*:\s*"([^"]+)"', r)[:1]:
                out.append(self.m.call("code_read", {"handle": h}))
        elif kind == "callers" and self.use_callers:
            # NTI-6 build: one call returns each use with its enclosing symbol.
            out.append(self.m.call("code_callers", {"name": sym, "limit": 100}))
        elif kind == "callers":
            r = self.m.call("code_refs", {"name": sym, "limit": 100})
            out.append(r)
            # refs give (path, line) only: the agent needs each file's outline to name the enclosing function.
            for path in sorted(set(re.findall(r'"path"\s*:\s*"([^"]+)"', r))):
                out.append(self.m.call("code_outline", {"path": path}))
        elif kind == "outline":
            out.append(self.m.call("code_outline", {"path": "src/" + q["file"]}))
        elif kind == "route":
            r = self.m.call("code_refs", {"name": q["handler"], "limit": 20})
            out.append(r)
            try:
                refs = json.loads(r).get("refs", [])
            except ValueError:
                refs = []
            for ref in refs[:3]:
                # The agent reads the referencing line to see the route path.
                out.append(lines_of(self.root, ref["path"], int(ref["line"]) - 1, int(ref["line"]) + 1))
        return out

    def close(self):
        self.m.close()


class SerenaArm:
    """Serena over MCP with rust-analyzer: find_symbol / find_referencing_symbols / get_symbols_overview."""
    name = "serena"

    def __init__(self, root, binary):
        self.root = root
        home = os.environ.get("NTI6_HOME", "/tmp/nti6/home")
        # rust-analyzer, cargo and rustc are linked into <home>/.cargo/bin (the real toolchain binaries, not the
        # rustup proxies, which would look for a toolchain under the study's empty HOME).
        env = {"PATH": os.path.join(home, ".cargo/bin") + ":" + os.path.dirname(binary) + ":/usr/bin:/bin",
               "HOME": home, "DO_NOT_TRACK": "1"}
        os.makedirs(env["HOME"], exist_ok=True)
        self.m = Mcp([binary, "start-mcp-server", "--project", root, "--transport", "stdio",
                      "--enable-web-dashboard", "false", "--enable-gui-log-window", "false",
                      "--open-web-dashboard", "false", "--log-level", "ERROR", "--agent-interface", "tools"],
                     env=env, init_timeout=900)
        self.tool_names = self.m.tools()

    def ask(self, q):
        out = []
        kind, sym = q["kind"], q["symbol"]
        if kind in ("definition", "type"):
            out.append(self.m.call("find_symbol", {"name_path_pattern": sym, "include_body": True}, timeout=600))
        elif kind == "callers":
            # A method's name path includes its impl (`impl AppState/demote_cooling`): look it up first.
            rel = "src/" + q["def_file"]
            found = self.m.call("find_symbol", {"name_path_pattern": sym, "relative_path": rel}, timeout=600)
            out.append(found)
            m = re.search(r'"name_path"\s*:\s*"([^"]+)"', found)
            out.append(self.m.call("find_referencing_symbols",
                                   {"name_path": m.group(1) if m else sym, "relative_path": rel}, timeout=600))
        elif kind == "outline":
            out.append(self.m.call("get_symbols_overview", {"relative_path": "src/" + q["file"]}, timeout=600))
        elif kind == "route":
            out.append(self.m.call("search_for_pattern", {"substring_pattern": re.escape(sym)}, timeout=600))
        return out

    def close(self):
        self.m.close()


class TokenSaveArm:
    """TokenSave over MCP (tool names discovered at start; the mapping is printed into the results)."""
    name = "tokensave"

    def __init__(self, root, binary, mapping):
        env = {"PATH": "/usr/bin:/bin", "HOME": "/tmp/nti6/home", "TOKENSAVE_TELEMETRY": "off", "DO_NOT_TRACK": "1"}
        self.root = root
        self.map = mapping
        self.m = Mcp([binary] + mapping["argv"], env=env, cwd=root, init_timeout=900)
        self.tool_names = self.m.tools()

    def ask(self, q):
        spec = self.map[q["kind"]]
        out = []
        subs = {"$SYMBOL": q["symbol"], "$FILE": q.get("file", ""), "$DEF_FILE": q.get("def_file", ""),
                "$HANDLER": q.get("handler", "")}

        def fill(v):
            # Substitute inside string values only (a symbol may hold quotes, so no text-level JSON edit).
            if isinstance(v, str):
                for k, x in subs.items():
                    v = v.replace(k, x)
                return v
            if isinstance(v, dict):
                return {k: fill(x) for k, x in v.items()}
            if isinstance(v, list):
                return [fill(x) for x in v]
            return v

        for name, args in spec:
            out.append(self.m.call(name, fill(args), timeout=600))
        return out

    def close(self):
        self.m.close()


def solved(q, outputs):
    """Every fact must appear; caller names must appear as whole words (an outline lists names, not `fn name`)."""
    text = "\n".join(outputs)
    if q["kind"] == "callers":
        missing = [f for f in q["facts"] if not re.search(r"\b" + re.escape(f) + r"\b", text)]
    else:
        missing = [f for f in q["facts"] if f not in text]
    return not missing, missing


def main():
    ap = argparse.ArgumentParser(description="NTI-6 code-graph token study")
    ap.add_argument("--questions", required=True)
    ap.add_argument("--root", required=True, help="project folder (copy of crates/nexus-router9)")
    ap.add_argument("--arms", default="grep-read,emb3,emb3-callers,serena,tokensave")
    ap.add_argument("--embodb", help="nexus-embodb binary")
    ap.add_argument("--serena", help="serena binary")
    ap.add_argument("--tokensave", help="tokensave binary")
    ap.add_argument("--tokensave-map", help="JSON: argv + per-kind tool call list")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    qs = json.load(open(a.questions))
    rows = []
    for arm_name in a.arms.split(","):
        t0 = time.time()
        if arm_name == "grep-read":
            arm = GrepArm(a.root)
        elif arm_name == "emb3":
            arm = Emb3Arm(a.root, a.embodb)
        elif arm_name == "emb3-callers":
            arm = Emb3Arm(a.root, a.embodb, use_callers=True)
        elif arm_name == "serena":
            arm = SerenaArm(a.root, a.serena)
        elif arm_name == "tokensave":
            arm = TokenSaveArm(a.root, a.tokensave, json.load(open(a.tokensave_map)))
        else:
            sys.exit(f"unknown arm {arm_name}")
        start_s = round(time.time() - t0, 1)
        for q in qs:
            t1 = time.time()
            try:
                outs = arm.ask(q)
                err = None
            except Exception as e:  # noqa: BLE001 - a failed call is recorded as an unsolved question
                outs, err = [], type(e).__name__ + ": " + str(e)[:200]
            ok, missing = solved(q, outs)
            rows.append({"arm": arm_name, "id": q["id"], "kind": q["kind"], "solved": ok, "missing": missing,
                         "calls": len(outs), "tokens": sum(len(o) for o in outs) // 4,
                         "seconds": round(time.time() - t1, 2), "start_seconds": start_s, "error": err,
                         "outputs": [o[:20000] for o in outs]})
        if hasattr(arm, "close"):
            arm.close()
    with open(a.out, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    print(f"{'arm':10} {'solved':>7} {'tokens':>8} {'calls':>6} {'tok/solved':>10}")
    for arm_name in a.arms.split(","):
        rs = [r for r in rows if r["arm"] == arm_name]
        s = sum(r["solved"] for r in rs)
        t = sum(r["tokens"] for r in rs)
        c = sum(r["calls"] for r in rs)
        print(f"NTI6 {arm_name:10} {s:>3}/{len(rs):<3} {t:>8} {c:>6} {t // max(s, 1):>10}")
        for r in rs:
            if not r["solved"]:
                print(f"     unsolved {r['id']}: missing {r['missing']} {r['error'] or ''}")


if __name__ == "__main__":
    main()
