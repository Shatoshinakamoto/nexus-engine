"""tests/real/runtime/tool_loop_bench.py -- NRT-6: fixed tool-calling task set per model family, native, over HTTP.

Purpose: measure how often each chat model family calls the right tool with the right arguments, keeps quiet when
no tool is needed, and answers from a tool result in a full OpenAI multi-turn loop -- served by the native NEXUS
runtime (no Ollama or llama.cpp). One `nexus-runtime serve` per model; each model file is hard-linked into a fresh
temporary models folder (the runtime refuses symlinks leaving that folder, CWE-59) and nothing is written to it.

NXDB-43 / PC-NXDB-43-1 (2026-12-20): `--catalog N` adds N-3 fixed distractor tools (13, 36 or 120 in the plan), and
`--route lean|recall` sends each request only the tools `nxdb tools route` picks for it (binary from `--nxdb` or
NXDB_BIN), so "all tools" and "routed tools" are compared on the same tasks; prompt tokens come from `usage`.

Inputs: `--model NAME=PATH[,MMPROJ]` (GGUF or .nexus, repeatable; an optional projector GGUF is linked in beside it
as `mmproj-m.gguf`, which selects e.g. Voxtral's own Mistral renderer), `--out FILE` (JSON results). Binaries from NEXUS_BIN_DIR
(default target/release). Output: per-model task results and a success rate, as JSON and a printed table.

Security: talks only to 127.0.0.1 on a free port; the tool results are fixed strings in this file (no real tools run);
requests use temperature 0 and a token cap (CWE-400). Model paths are local files given by the operator.

Run: python3 -I tests/real/runtime/tool_loop_bench.py --model qwen=/path/qwen.gguf --out results.json
     python3 -I tests/real/runtime/tool_loop_bench.py --model qwen=/path/qwen.gguf --catalog 120 --out all.json
     python3 -I tests/real/runtime/tool_loop_bench.py --model qwen=/path/qwen.gguf --catalog 120 --route lean \
         --nxdb /path/nxdb --out routed.json
"""
import argparse
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import exe  # noqa: E402

TOOLS = [
    {"type": "function", "function": {"name": "get_weather", "description": "Get the current weather for a city",
     "parameters": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}}},
    {"type": "function", "function": {"name": "convert_currency", "description": "Convert an amount between currencies",
     "parameters": {"type": "object", "properties": {"amount": {"type": "number"}, "from": {"type": "string"},
                    "to": {"type": "string"}}, "required": ["amount", "from", "to"]}}},
    {"type": "function", "function": {"name": "send_email", "description": "Send an email",
     "parameters": {"type": "object", "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
                    "required": ["to", "body"]}}},
]

# Distractor tools for --catalog: verb x noun, none about weather, money or mail, fixed order (reproducible).
_VERBS = ["create", "delete", "list", "update", "search", "archive", "share", "export"]
_NOUNS = ["calendar_event", "file", "invoice", "ticket", "contact", "note", "repository", "playlist", "reminder",
          "photo", "order", "meeting_room", "expense", "document", "task"]


def catalog(n: int) -> list:
    """The 3 task tools plus n-3 distractors (n in 3..123)."""
    if not 3 <= n <= 3 + len(_VERBS) * len(_NOUNS):
        raise SystemExit("--catalog must be 3..123")
    extra = []
    for noun in _NOUNS:
        for verb in _VERBS:
            if len(extra) == n - 3:
                break
            words = noun.replace("_", " ")
            extra.append({"type": "function", "function": {
                "name": f"{verb}_{noun}", "description": f"{verb.capitalize()} a {words} in the user's account",
                "parameters": {"type": "object", "properties": {"id": {"type": "string"},
                               "text": {"type": "string"}}, "required": ["id"]}}})
    return TOOLS + extra


class Router:
    """Picks tools per request with `nxdb tools route` (read-only; the tools file is this script's own catalog)."""

    def __init__(self, nxdb: str | None, mode: str, tools: list):
        self.mode, self.tools = mode, tools
        self.nxdb = nxdb
        self.file = None
        if mode != "none":
            if not nxdb or not Path(nxdb).is_file():
                raise SystemExit("--route needs the nxdb binary (--nxdb or NXDB_BIN)")
            fd, name = tempfile.mkstemp(prefix="tool-bench-", suffix=".json")
            with os.fdopen(fd, "w") as f:
                json.dump(tools, f)
            self.file = name

    def pick(self, prompt: str, called: list) -> list:
        if self.mode == "none":
            return self.tools
        # SECURITY: argument list, no shell (CWE-78); bounded run time.
        cmd = [self.nxdb, "tools", "route", self.file, "--request", prompt, "--mode", self.mode]
        if called:
            cmd += ["--called", ",".join(called)]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=True)
        names = set(json.loads(r.stdout)["names"])
        return [t for t in self.tools if t["function"]["name"] in names]

    def close(self):
        if self.file:
            os.unlink(self.file)


ROUTER = None

# Each task: prompt, expected tool (None = must answer without a tool), argument check, fixed tool result, and a
# word the final answer must contain after the tool result (None = no loop step).
TASKS = [
    {"id": "weather-paris", "prompt": "What is the weather in Paris right now?", "tool": "get_weather",
     "args": lambda a: str(a.get("city", "")).lower().startswith("paris"),
     "result": {"city": "Paris", "temp_c": 31, "sky": "sunny"}, "answer_has": "31"},
    {"id": "weather-tokyo", "prompt": "Is it raining in Tokyo? Check the weather.", "tool": "get_weather",
     "args": lambda a: "tokyo" in str(a.get("city", "")).lower(),
     "result": {"city": "Tokyo", "temp_c": 14, "sky": "heavy rain"}, "answer_has": "rain"},
    {"id": "currency", "prompt": "Convert 100 US dollars to euros.", "tool": "convert_currency",
     "args": lambda a: float(a.get("amount", 0)) == 100 and "usd" in str(a.get("from", "")).lower()
     and "eur" in str(a.get("to", "")).lower(),
     "result": {"amount": 100, "from": "USD", "to": "EUR", "converted": 92.4}, "answer_has": "92"},
    {"id": "email", "prompt": "Send an email to bob@example.com that says the meeting moved to 3 pm.", "tool": "send_email",
     "args": lambda a: a.get("to") == "bob@example.com" and "3" in str(a.get("body", "")),
     "result": {"status": "sent"}, "answer_has": None},
    {"id": "no-tool", "prompt": "What is 2 plus 2? Answer with the number only.", "tool": None,
     "args": None, "result": None, "answer_has": "4"},
]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def post(port: int, body: dict) -> tuple:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=1800)
    try:
        c.request("POST", "/v1/chat/completions", json.dumps(body), {"Content-Type": "application/json"})
        r = c.getresponse()
        return r.status, json.loads(r.read())
    finally:
        c.close()


def run_task(port: int, task: dict) -> dict:
    """Runs one task (and its loop step) and returns what happened; never raises on a model mistake."""
    out = {"id": task["id"], "call_ok": False, "answer_ok": None, "detail": ""}
    msgs = [{"role": "user", "content": task["prompt"]}]
    tools = ROUTER.pick(task["prompt"], [])
    out["tools_sent"] = len(tools)
    out["needed_tool_sent"] = task["tool"] is None or any(t["function"]["name"] == task["tool"] for t in tools)
    t0 = time.time()
    st, d = post(port, {"model": "m", "messages": msgs, "max_tokens": 120, "temperature": 0,
                        "tools": tools, "tool_choice": "auto"})
    out["seconds"] = round(time.time() - t0, 1)
    out["prompt_tokens"] = (d.get("usage") or {}).get("prompt_tokens") if st == 200 else None
    if st != 200:
        out["detail"] = f"http {st}"
        return out
    msg = d["choices"][0]["message"]
    calls = msg.get("tool_calls") or []
    if task["tool"] is None:
        out["call_ok"] = not calls
        out["answer_ok"] = (not calls) and task["answer_has"] in (msg.get("content") or "")
        out["detail"] = json.dumps(calls[0]["function"]) if calls else (msg.get("content") or "")[:160]
        return out
    if not calls:
        out["detail"] = "no call: " + (msg.get("content") or "")[:160]
        return out
    fn = calls[0]["function"]
    out["detail"] = json.dumps(fn)
    try:
        args = json.loads(fn["arguments"])
        out["call_ok"] = fn["name"] == task["tool"] and bool(task["args"](args))
    except (ValueError, TypeError):
        out["call_ok"] = False
    if task["answer_has"] is None:
        return out
    hist = msgs + [{"role": "assistant", "content": None, "tool_calls": calls[:1]},
                   {"role": "tool", "tool_call_id": calls[0]["id"], "content": json.dumps(task["result"])}]
    tools2 = ROUTER.pick(task["prompt"], [fn["name"]])
    st, d = post(port, {"model": "m", "messages": hist, "max_tokens": 120, "temperature": 0,
                        "tools": tools2, "tool_choice": "auto"})
    if st != 200:
        out["answer_ok"] = False
        out["detail"] += f" | loop http {st}"
        return out
    ans = d["choices"][0]["message"].get("content") or ""
    out["answer_ok"] = task["answer_has"].lower() in ans.lower() and not d["choices"][0]["message"].get("tool_calls")
    out["answer"] = ans[:200]
    return out


def link_in(src: Path, dst: Path) -> None:
    """Hard link (the runtime refuses symlinks out of its models folder, CWE-59); copy across file systems."""
    try:
        os.link(src, dst)
    except OSError:
        shutil.copyfile(src, dst)


def bench_model(name: str, path: Path, mmproj: Path | None = None) -> dict:
    tmp = tempfile.mkdtemp(prefix="nexus-tool-bench-")
    try:
        link_in(path, Path(tmp) / ("m" + path.suffix))
        if mmproj is not None:
            link_in(mmproj, Path(tmp) / "mmproj-m.gguf")
        port = free_port()
        proc = subprocess.Popen([str(exe("nexus-runtime")), "serve", "--models-dir", tmp, "--port", str(port)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(200):
                try:
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
                    c.request("GET", "/health")
                    c.getresponse().read()
                    c.close()
                    break
                except OSError:
                    time.sleep(0.1)
            results = [run_task(port, t) for t in TASKS]
        finally:
            proc.terminate()
            proc.wait(timeout=30)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    calls = sum(r["call_ok"] for r in results)
    loops = [r["answer_ok"] for r in results if r["answer_ok"] is not None]
    pt = [r["prompt_tokens"] for r in results if r.get("prompt_tokens") is not None]
    return {"model": name, "file": path.name, "catalog": len(ROUTER.tools), "route": ROUTER.mode, "tasks": results,
            "call_ok": calls, "tasks_total": len(results), "answer_ok": sum(bool(x) for x in loops),
            "answers_total": len(loops), "prompt_tokens_total": sum(pt) if pt else None,
            "tools_sent_mean": round(sum(r["tools_sent"] for r in results) / len(results), 1)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--model", action="append", required=True, help="NAME=PATH[,MMPROJ] of a GGUF or .nexus file")
    ap.add_argument("--out", required=True)
    ap.add_argument("--catalog", type=int, default=3, help="tools offered: 3 task tools + distractors (13/36/120)")
    ap.add_argument("--route", choices=["none", "lean", "recall"], default="none",
                    help="none = every tool every request; lean/recall = nxdb tools route per request")
    ap.add_argument("--nxdb", default=os.environ.get("NXDB_BIN"), help="nxdb binary for --route (or NXDB_BIN)")
    a = ap.parse_args()
    global ROUTER
    ROUTER = Router(a.nxdb, a.route, catalog(a.catalog))
    report = []
    for spec in a.model:
        name, _, p = spec.partition("=")
        p, _, proj = p.partition(",")
        path = Path(p)
        mmproj = Path(proj) if proj else None
        if not path.is_file() or (mmproj is not None and not mmproj.is_file()):
            print(f"missing model file for {name}", file=sys.stderr)
            return 2
        r = bench_model(name, path, mmproj)
        report.append(r)
        print(f"{name} (catalog {r['catalog']}, route {r['route']}): calls {r['call_ok']}/{r['tasks_total']}, "
              f"loop answers {r['answer_ok']}/{r['answers_total']}, prompt tokens {r['prompt_tokens_total']}, "
              f"tools sent {r['tools_sent_mean']}")
        for t in r["tasks"]:
            print(f"  {t['id']:<14} call={'ok' if t['call_ok'] else 'NO'} answer={t['answer_ok']} {t['detail'][:120]}")
        sys.stdout.flush()
    Path(a.out).write_text(json.dumps(report, indent=2))
    ROUTER.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
