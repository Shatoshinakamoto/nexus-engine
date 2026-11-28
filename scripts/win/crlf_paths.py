#!/usr/bin/env python3
"""scripts/win/crlf_paths.py -- W7 real-run: CRLF and Windows path handling with a real model (TEST TOOLING).

Purpose: this PC checks files out with CRLF (git core.autocrlf=true) and uses Windows paths, so the loader and CLI
must give the same answer whatever the line endings and however the folder is spelled. Each case compiles the pinned
SmolLM2-135M-Instruct checkpoint with `nexus-ollama compile`, runs `nexus-runtime run` at temperature 0 and compares
prompt token ids and greedy tokens with the pinned Hugging Face reference used by W1. A last group drives the real
`nexus-runtime serve` with a models folder whose name has spaces and non-ASCII letters, and sends Windows-style
hostile model names.

Inputs / trust boundary: --models (digest-verified folder from scripts/real/fetch_models.py), --bin (release binaries
built from this checkout), --work (a new folder). Output: one PASS/FAIL line per case on stdout; exit 1 on any FAIL.
Security controls: arguments passed as lists, never a shell (CWE-78); the server listens on 127.0.0.1 only and is
stopped at the end; hostile names are expected to be refused (CWE-22, CWE-67 Windows device names); nothing is
downloaded; --work must not exist so nothing is overwritten (CWE-73).
Dependencies: Python 3.9+ standard library only.
Usage: python -I scripts/win/crlf_paths.py --models DIR --bin target/release --work NEWDIR
"""
import argparse
import json
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODEL = "smollm2-135m-instruct"
failed = []


def check(name, ok, detail=""):
    """Prints one result line and remembers failures. detail is trimmed so a log stays readable."""
    if not ok:
        failed.append(name)
    print(f"{'PASS' if ok else 'FAIL'} {name} {str(detail)[:300]}", flush=True)


def to_crlf(folder: Path):
    """Rewrites every text file of a model folder with CRLF line endings (what a Windows editor or git can do)."""
    for f in folder.iterdir():
        if f.suffix in (".json", ".txt"):
            data = f.read_bytes().replace(b"\r\n", b"\n")
            if b"\n" not in data:
                data += b"\n"
            f.write_bytes(data.replace(b"\n", b"\r\n"))


def compile_and_compare(bin_dir: Path, source: str, out: str, ref: dict, name: str, cwd=None):
    """Compiles `source` and compares prompt ids and greedy tokens with the reference for every prompt."""
    c = subprocess.run([str(bin_dir / "nexus-ollama.exe"), "compile", source, "--output", out, "--policy", "f16"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900, cwd=cwd)
    if c.returncode != 0:
        check(name, False, "compile: " + c.stderr.strip().splitlines()[-1])
        return
    bad = []
    for rec in ref["models"][MODEL]["prompts"]:
        r = subprocess.run([str(bin_dir / "nexus-runtime.exe"), "run", out, "--prompt", rec["prompt"], "--max-tokens",
                            str(ref["new_tokens"]), "--temp", "0", "--json", "--include-prompt-token-ids"],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=900, cwd=cwd)
        if r.returncode != 0:
            bad.append("run: " + r.stderr.strip()[-200:])
            break
        got = json.loads(r.stdout)
        if got["prompt_token_ids"] != rec["hf_prompt_ids"]:
            bad.append(f"prompt ids differ for {rec['prompt']!r}")
        if got["token_ids"] != rec["plain"]["token_ids"]:
            bad.append(f"greedy tokens differ for {rec['prompt']!r}")
    check(name, not bad, "; ".join(bad))


def call(port: int, path: str, body=None):
    """One HTTP request to the local server; returns (status, text). Status 0 when the connection fails."""
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=600) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except OSError as e:
        return 0, str(e)


def server_cases(bin_dir: Path, models_dir: Path):
    """Serves a folder with spaces and non-ASCII letters; checks listing, generation and hostile Windows names."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with open(models_dir.parent / "server.log", "wb") as log:
        proc = subprocess.Popen([str(bin_dir / "nexus-runtime.exe"), "serve", "--models-dir", str(models_dir), "--port", str(port)],
                                stdout=log, stderr=subprocess.STDOUT)
        try:
            for _ in range(100):
                if call(port, "/health")[0] == 200:
                    break
                time.sleep(0.2)
            st, body = call(port, "/v1/models")
            check("server lists a model in a spaced non-ASCII folder", st == 200 and "tiny" in body, body)
            msg = [{"role": "user", "content": "Hello"}]
            st, body = call(port, "/v1/chat/completions", {"model": "tiny", "messages": msg, "max_tokens": 8, "temperature": 0})
            check("server generates from that folder", st == 200, body)
            for name in ("..\\..\\tiny", "../tiny", "C:\\Windows\\win.ini", "\\\\localhost\\c$\\x", "CON", "NUL", "COM1",
                         "tiny::$DATA", "tiny."):
                st, body = call(port, "/v1/chat/completions", {"model": name, "messages": msg, "max_tokens": 4})
                # A trailing dot names the same file on Windows; both a refusal and "not found" are safe.
                check(f"hostile or odd model name {name!r} is refused", st in (400, 403, 404, 422), f"status {st} {body}")
            # A trailing space is trimmed by the server; that may only ever resolve to the model of that name.
            st, body = call(port, "/v1/chat/completions", {"model": "tiny ", "messages": msg, "max_tokens": 4})
            check("trailing space resolves to the same model or is refused", st in (400, 404) or (st == 200 and json.loads(body)["model"] == "tiny"), f"status {st}")
            st, _ = call(port, "/health")
            check("server still healthy afterwards", st == 200)
        finally:
            proc.kill()
            proc.wait(30)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--models", required=True, type=Path)
    ap.add_argument("--bin", required=True, type=Path)
    ap.add_argument("--work", required=True, type=Path)
    a = ap.parse_args()
    work = a.work.resolve()
    work.mkdir(parents=True, exist_ok=False)
    bin_dir = a.bin.resolve()
    ref = json.loads((ROOT / "tests/real/runtime/fixtures/greedy_reference.json").read_text(encoding="utf-8"))
    src = a.models.resolve() / MODEL

    # 1. CRLF copies of every text file of the checkpoint (tokenizer, merges, configs).
    crlf = work / "crlf"
    shutil.copytree(src, crlf)
    to_crlf(crlf)
    compile_and_compare(bin_dir, str(crlf), str(work / "crlf.nexus"), ref, "CRLF tokenizer and config files give reference tokens")

    # 2. Path spellings. The copy is shared; each case names it differently.
    odd = work / "mod els é 模型 (x)"
    shutil.copytree(src, odd)
    compile_and_compare(bin_dir, str(odd), str(odd / "out file é.nexus"), ref, "spaces and non-ASCII path")
    compile_and_compare(bin_dir, odd.as_posix(), (work / "fwd.nexus").as_posix(), ref, "forward slashes")
    compile_and_compare(bin_dir, ".\\" + odd.name + "\\", ".\\rel.nexus", ref, "relative path with trailing backslash", cwd=work)
    compile_and_compare(bin_dir, "\\\\?\\" + str(odd), str(work / "unc.nexus"), ref, "\\\\?\\ extended-length prefix")
    deep = work
    while len(str(deep)) < 280:
        deep = deep / ("deep-folder-" + "x" * 20)
    try:
        shutil.copytree(src, "\\\\?\\" + str(deep))
        compile_and_compare(bin_dir, str(deep), str(work / "deep.nexus"), ref, f"path longer than 260 characters ({len(str(deep))})")
    except OSError as e:
        check("path longer than 260 characters (setup)", False, e)

    # 3. The server on an awkward folder.
    served = work / "served é 模型 dir"
    served.mkdir()
    shutil.copy(work / "crlf.nexus", served / "tiny.nexus")
    server_cases(bin_dir, served)
    print(f"failed: {len(failed)} {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
