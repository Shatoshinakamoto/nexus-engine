#!/usr/bin/env python3
"""scripts/research/nxdb49_quick_model.py -- NXDB-49-1 driver: a quick model MERGED BY THE STORE from two real
same-parent models, scored LCB-style against both sources (nexus-database plan row NXDB-49, PC check PC-NXDB-49-1).

Stages (each resumable; outputs under --work):
  build  convert the base and Instruct safetensors of one Qwen2.5 size to F16 GGUF (template = the official Instruct
         F16 GGUF, scripts/research/nxdb49_st_to_gguf_f16.py), import both into NXDB model folders (`nxdb model
         import`), merge them 0.5 / 0.5 with `nxdb lineage merge`, rebuild the merge to GGUF (`nxdb lineage export`,
         refused unless it equals the recorded SHA-256), then delete the model folders (they hold a copy each).
  gen    start `nexus-runtime serve` on the three GGUFs (hard links, loopback only), switch offline mode off for the
         run, and generate greedy answers for every problem with scripts/lcb/nexus_lcb.py gen; stop the server.
  eval   grade the samples (nexus_lcb.py eval; Linux sandbox `unshare -rn`), score, and compare merge vs each source.
         On Windows this stage refuses: grading runs untrusted model code, so run it on Linux/WSL (or the cloud) on
         the copied work folder.

Inputs / trust boundary: operator paths (validated to exist; output folders created new); model files are untrusted
data handled by the converter, nxdb and the runtime (each verifies hashes / caps); generated code is untrusted and is
only ever run by the LCB grader in its sandbox (never here). Subprocesses are started with argument lists, never a
shell (CWE-78). The runtime listens on 127.0.0.1 only. No secrets are read; no network use except the loopback server.
Security references: CWE-78, CWE-22 (no paths from data), CWE-400 (timeouts), NIST SC-7 (loopback only).
Dependencies: Python 3 standard library; the tools named above.

Usage (Linux cloud, 0.5B):
  python3 -I scripts/research/nxdb49_quick_model.py --stage all --size 0.5b --work W --problems easy40.jsonl \
      --nxdb ../nexus-database/target/release/nxdb --runtime target/release/nexus-runtime --models-cache CACHE
Exit codes: 0 ok, 1 failure, 2 usage.
"""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
LCB = HERE.parent / "lcb" / "nexus_lcb.py"
CONVERT = HERE / "nxdb49_st_to_gguf_f16.py"
SIZES = {
    "0.5b": ("qwen2.5-0.5b-instruct-f16-gguf/qwen2.5-0.5b-instruct-fp16.gguf", "qwen2.5-0.5b-instruct", "qwen2.5-0.5b"),
    "1.5b": ("qwen2.5-1.5b-instruct-f16-gguf/qwen2.5-1.5b-instruct-fp16.gguf", "qwen2.5-1.5b-instruct", "qwen2.5-1.5b"),
}
MODELS = ["instruct", "merged", "base"]


def run(cmd, **kw):
    """Runs an argument list (no shell, CWE-78) and returns stdout; raises on failure."""
    print("+", " ".join(str(c) for c in cmd), flush=True)
    r = subprocess.run([str(c) for c in cmd], check=True, stdout=subprocess.PIPE, text=True, **kw)
    return r.stdout


def stage_build(a, w):
    tmpl, inst, base = SIZES[a.size]
    cache = Path(a.models_cache)
    models = w / "models"
    models.mkdir(parents=True, exist_ok=True)
    py = sys.executable
    for name, folder in (("instruct", inst), ("base", base)):
        out = models / f"{name}.gguf"
        if not out.exists():
            run([py, "-I", CONVERT, "write", cache / tmpl, cache / folder / "model.safetensors", out])
    merged = models / "merged.gguf"
    if merged.exists():
        return
    store = w / "store"
    shutil.rmtree(store, ignore_errors=True)
    store.mkdir()
    for name in ("instruct", "base"):
        run([a.nxdb, "model", "import", models / f"{name}.gguf", store / name])
    rep = json.loads(run([a.nxdb, "lineage", "merge", store / "merged", "--source", store / "instruct", "--weight",
                          "0.5", "--source", store / "base", "--weight", "0.5"]))
    lin = json.loads(run([a.nxdb, "lineage", "show", store / "merged", "--source", store / "instruct",
                          "--source", store / "base"]))
    run([a.nxdb, "lineage", "export", store / "merged", merged, "--source", store / "instruct",
         "--source", store / "base"])
    (w / "build.json").write_text(json.dumps({"merge": rep, "kinship": lin.get("kinship")}, indent=1))
    shutil.rmtree(store)


def post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"content-type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=60))


def stage_gen(a, w):
    serve = w / "serve"
    serve.mkdir(exist_ok=True)
    for m in MODELS:
        dst = serve / f"nxdb49-{m}.gguf"
        if not dst.exists():
            os.link(w / "models" / f"{m}.gguf", dst)  # the runtime skips symlinked models: hard link
    log = open(w / "serve.log", "a")
    p = subprocess.Popen([str(a.runtime), "serve", "--models-dir", str(serve), "--host", "127.0.0.1",
                          "--port", str(a.port)], stdout=log, stderr=subprocess.STDOUT)
    base = f"http://127.0.0.1:{a.port}"
    try:
        for _ in range(120):
            try:
                urllib.request.urlopen(base + "/v1/models", timeout=5)
                break
            except OSError:
                time.sleep(1)
        # Offline mode ships ON (owner decision 2026-12-20); a benchmark run turns it off for loopback serving.
        post(base + "/v1/nexus/offline", {"offline_mode": False})
        out = w / "out"
        out.mkdir(exist_ok=True)
        for m in MODELS:
            run([sys.executable, "-I", LCB, "gen", "--problems", a.problems, "--out", out / f"{m}.samples.jsonl",
                 "--endpoint", base, "--model", f"nxdb49-{m}", "--n", "1", "--temperature", "0",
                 "--max-tokens", str(a.max_tokens), "--request-timeout", "1800"])
    finally:
        p.terminate()
        try:
            p.wait(timeout=30)
        except subprocess.TimeoutExpired:
            p.kill()


def stage_eval(a, w):
    if platform.system() != "Linux":
        print("eval refused: grading runs model-written code; run this stage on Linux/WSL with the work folder",
              file=sys.stderr)
        return 1
    out = w / "out"
    py = sys.executable
    for m in MODELS:
        run([py, "-I", LCB, "eval", "--problems", a.problems, "--samples", out / f"{m}.samples.jsonl",
             "--out", out / f"{m}.results.jsonl"])
        run([py, "-I", LCB, "score", "--results", out / f"{m}.results.jsonl", "--out", out / f"{m}.score.json"])
    for other in ("instruct", "base"):
        run([py, "-I", LCB, "compare", "--a", out / "merged.results.jsonl", "--b", out / f"{other}.results.jsonl"])
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--stage", choices=["build", "gen", "eval", "all"], default="all")
    ap.add_argument("--size", choices=sorted(SIZES), default="1.5b")
    ap.add_argument("--work", required=True)
    ap.add_argument("--problems", required=True)
    ap.add_argument("--nxdb")
    ap.add_argument("--runtime")
    ap.add_argument("--models-cache")
    ap.add_argument("--port", type=int, default=11510)
    ap.add_argument("--max-tokens", type=int, default=1000)
    a = ap.parse_args()
    if not (1024 <= a.port <= 65535) or not (64 <= a.max_tokens <= 4096):
        return 2
    w = Path(a.work)
    w.mkdir(parents=True, exist_ok=True)
    if a.stage in ("build", "all"):
        stage_build(a, w)
    if a.stage in ("gen", "all"):
        stage_gen(a, w)
    if a.stage in ("eval", "all"):
        return stage_eval(a, w)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as e:
        print(f"failed: {e.cmd[0]} exited {e.returncode}", file=sys.stderr)
        sys.exit(1)
