"""tests/real/runtime/tool_loop_bench.py -- NRT-6: fixed tool-calling task set per model family, native, over HTTP.

Purpose: measure how often each chat model family calls the right tool with the right arguments, keeps quiet when
no tool is needed, and answers from a tool result in a full OpenAI multi-turn loop -- served by the native NEXUS
runtime (no Ollama or llama.cpp). One `nexus-runtime serve` per model; each model file is hard-linked into a fresh
temporary models folder (the runtime refuses symlinks leaving that folder, CWE-59) and nothing is written to it.

Inputs: `--model NAME=PATH[,MMPROJ]` (GGUF or .nexus, repeatable; an optional projector GGUF is linked in beside it
as `mmproj-m.gguf`, which selects e.g. Voxtral's own Mistral renderer), `--out FILE` (JSON results). Binaries from NEXUS_BIN_DIR
(default target/release). Output: per-model task results and a success rate, as JSON and a printed table.

Security: talks only to 127.0.0.1 on a free port; the tool results are fixed strings in this file (no real tools run);
requests use temperature 0 and a token cap (CWE-400). Model paths are local files given by the operator.

Run: python3 -I tests/real/runtime/tool_loop_bench.py --model qwen=/path/qwen.gguf --out results.json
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
    t0 = time.time()
    st, d = post(port, {"model": "m", "messages": msgs, "max_tokens": 120, "temperature": 0,
                        "tools": TOOLS, "tool_choice": "auto"})
    out["seconds"] = round(time.time() - t0, 1)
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
    st, d = post(port, {"model": "m", "messages": hist, "max_tokens": 120, "temperature": 0,
                        "tools": TOOLS, "tool_choice": "auto"})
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
    return {"model": name, "file": path.name, "tasks": results, "call_ok": calls, "tasks_total": len(results),
            "answer_ok": sum(bool(x) for x in loops), "answers_total": len(loops)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--model", action="append", required=True, help="NAME=PATH[,MMPROJ] of a GGUF or .nexus file")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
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
        print(f"{name}: calls {r['call_ok']}/{r['tasks_total']}, loop answers {r['answer_ok']}/{r['answers_total']}")
        for t in r["tasks"]:
            print(f"  {t['id']:<14} call={'ok' if t['call_ok'] else 'NO'} answer={t['answer_ok']} {t['detail'][:120]}")
        sys.stdout.flush()
    Path(a.out).write_text(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
