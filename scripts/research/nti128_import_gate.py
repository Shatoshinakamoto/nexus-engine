#!/usr/bin/env python3
"""NTI-128 gate: import a real GGUF into a throwaway NEXUS library, then check nexus-runtime lists and loads it.

Purpose: the end-to-end check for plan row NTI-128 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md, "Import local
model files"): (1) the ignored Rust test core/tests/nti128_real_import.rs imports the file by copy, hard link and
move into <home>/.cache/nexus/models/imported/... and checks the refusals; (2) nexus-runtime is started with that
home (HOME points at the throwaway folder), /api/tags must list `imported--<publisher>--<model>` for each import,
and /api/generate on the copied model must return text.

Inputs: --gguf (absolute path of a real GGUF), --runtime (nexus-runtime binary), --out (results folder),
        --port (loopback port, default 21590).
Outputs: <out>/summary.json, <out>/tags.json, <out>/generate.json, <out>/runtime.log, <out>/import-test.log.
Security: the runtime binds 127.0.0.1 only (NIST SC-7); the child gets a minimal environment with a throwaway HOME
          so it cannot read the person's real library (CWE-200); no shell strings, argument lists only (CWE-78);
          the runtime is stopped in a finally block.
Exit code: 0 pass, 1 fail.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def http(method, url, body=None, timeout=120):
    """One loopback HTTP call; returns (status, parsed JSON or text)."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            try:
                return r.status, json.loads(raw)
            except ValueError:
                return r.status, raw
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--gguf", required=True)
    ap.add_argument("--runtime", default=os.path.join(ROOT, "target", "release", "nexus-runtime"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", type=int, default=21590)
    a = ap.parse_args()
    gguf = os.path.abspath(a.gguf)
    os.makedirs(a.out, exist_ok=True)
    checks = {}
    home = tempfile.mkdtemp(prefix="nti128-home-")
    lib = os.path.join(home, ".cache", "nexus", "models")
    os.makedirs(lib)
    empty_models = os.path.join(home, "runtime-models")
    os.makedirs(empty_models)

    # Step 1: the Rust import test (copy / link / move + refusals) on the real file.
    env = dict(os.environ, NTI128_SRC=gguf, NTI128_LIB=lib)
    t = subprocess.run(
        ["cargo", "test", "-p", "claude-rust-core", "--test", "nti128_real_import", "--", "--ignored", "--nocapture"],
        cwd=os.path.join(ROOT, "claude-rust"), env=env, capture_output=True, text=True, timeout=1800,
    )
    with open(os.path.join(a.out, "import-test.log"), "w") as f:
        f.write((t.stdout + t.stderr).replace(home, "<home>"))
    checks["import_test_passed"] = t.returncode == 0
    stem = os.path.splitext(os.path.basename(gguf))[0]
    want = sorted([f"imported--local--{stem}", "imported--gate--linked", "imported--gate--moved"])

    # Step 2: the runtime lists and loads the imported files.
    renv = {"HOME": home, "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    log = open(os.path.join(a.out, "runtime.log"), "w")
    proc = subprocess.Popen(
        [a.runtime, "serve", "--models-dir", empty_models, "--host", "127.0.0.1", "--port", str(a.port)],
        env=renv, stdout=log, stderr=subprocess.STDOUT,
    )
    base = f"http://127.0.0.1:{a.port}"
    try:
        for _ in range(120):
            try:
                if http("GET", base + "/health", timeout=2)[0] == 200:
                    break
            except OSError:
                pass
            time.sleep(0.5)
        st, tags = http("GET", base + "/api/tags")
        with open(os.path.join(a.out, "tags.json"), "w") as f:
            json.dump(tags, f, indent=2)
        names = sorted(m.get("name", "") for m in (tags.get("models", []) if isinstance(tags, dict) else []))
        names = [n.split(":")[0] if n.endswith(":latest") else n for n in names]
        checks["tags_status_200"] = st == 200
        checks["imports_listed"] = all(w in names for w in want)
        checks["listed_names"] = names
        t0 = time.time()
        st, gen = http("POST", base + "/api/generate", {
            "model": f"imported--local--{stem}", "prompt": "Once upon a time", "stream": False,
            "options": {"num_predict": 24, "temperature": 0},
        }, timeout=600)
        with open(os.path.join(a.out, "generate.json"), "w") as f:
            json.dump(gen, f, indent=2)
        text = gen.get("response", "") if isinstance(gen, dict) else ""
        checks["generate_status_200"] = st == 200
        checks["generate_text_nonempty"] = len(text.strip()) > 0
        checks["generate_seconds"] = round(time.time() - t0, 2)
        checks["generate_text"] = text[:200]
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()
    with open(os.path.join(a.out, "runtime.log")) as f:
        scrubbed = f.read().replace(home, "<home>")
    with open(os.path.join(a.out, "runtime.log"), "w") as f:
        f.write(scrubbed)
    ok = all(v for k, v in checks.items() if isinstance(v, bool))
    summary = {"verdict": "pass" if ok else "fail", "gguf": os.path.basename(gguf), "checks": checks}
    with open(os.path.join(a.out, "summary.json"), "w") as f:
        json.dump(summary, f, indent=2)
    print(json.dumps(summary, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
