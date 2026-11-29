#!/usr/bin/env python3 -I
"""tests/real/production/live_local_models.py -- convert and fuse the models already installed on a machine. TEST TOOLING.

Purpose: the owner asked that convert and fuse be proven on the model files they have installed (Ollama, LM Studio,
Hugging Face downloads), not only on the small pinned test models. This script takes local model files, exposes them
to a throw-away `nexus-runtime serve` through HARD LINKS in a temp models folder (no copies of large weights, the
originals are never written), then:
  * converts each to `.nxm` with the normal convert job and asks it a question (RR-LOCAL-Cnn),
  * fuses each given pair with the normal fuse job (linear 0.5/0.5), converts the result and asks it too (RR-LOCAL-Fnn).
Inputs: argv[1] = nexus-runtime binary; `--convert FILE...` and `--fuse A B` (repeatable); each FILE is an absolute
path to a GGUF / safetensors file (an Ollama blob may be passed with `--name NAME=PATH` to give it a readable name).
The temp folder must be on the same drive as the files (hard links); otherwise the file is skipped, never copied.
Outputs: one JSON line per check; exit 1 when a check fails. Model names and sizes are printed; paths are not.
Trust boundary: loopback port 18795, the temp folder is removed afterwards (only links and new outputs are deleted, the
original files stay), no outside network, no secrets. Nothing is installed.
Dependencies: Python standard library.
"""
import argparse, json, os, re, shutil, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H

ap = argparse.ArgumentParser()
ap.add_argument("binary")
ap.add_argument("--convert", nargs="*", default=[], help="files to convert to .nxm and chat with")
ap.add_argument("--fuse", nargs=2, action="append", default=[], metavar=("A", "B"), help="a pair to fuse (same architecture)")
ap.add_argument("--name", action="append", default=[], help="NAME=PATH: readable name for a file (e.g. an Ollama blob)")
ap.add_argument("--tmp", help="temp folder root on the same drive as the models (default: system temp)")
ap.add_argument("--prompt", default="What is the capital of France? Answer in one word.")
ap.add_argument("--policy", default="q8_0")
a = ap.parse_args()

SAFE = re.compile(r"[^A-Za-z0-9._-]+")
names = {}
for item in a.name:
    n, _, p = item.partition("=")
    names[os.path.abspath(p)] = SAFE.sub("-", n).strip("-")[:48] or "model"

files = list(dict.fromkeys([os.path.abspath(f) for f in a.convert] + [os.path.abspath(f) for pair in a.fuse for f in pair]))
if not files:
    print(json.dumps({"skipped": "no --convert or --fuse files given"}))
    sys.exit(3)

models = tempfile.mkdtemp(prefix="rr_local_models_", dir=a.tmp)
linked = {}  # abs path -> file name inside the models folder


def kind_of(path):
    with open(path, "rb") as f:
        head = f.read(8)
    if head[:4] == b"GGUF":
        return "gguf"
    return "safetensors" if path.endswith(".safetensors") else None


for f in files:
    k = kind_of(f) if os.path.isfile(f) else None
    # safetensors files are usually all called model.safetensors: name them after their folder.
    stem = os.path.basename(os.path.dirname(f)) if k == "safetensors" else os.path.splitext(os.path.basename(f))[0]
    base = names.get(f) or SAFE.sub("-", stem)[:48]
    if k is None:
        print(json.dumps({"id": "RR-LOCAL-SKIP", "file": base, "skipped": "not a GGUF or safetensors file"}))
        continue
    if k == "safetensors":
        # A safetensors model needs its folder (config.json, tokenizer): link the folder's small files too.
        d = os.path.join(models, base)
        os.makedirs(d, exist_ok=True)
        try:
            for side in os.listdir(os.path.dirname(f)):
                src = os.path.join(os.path.dirname(f), side)
                if os.path.isfile(src) and (side == os.path.basename(f) or side.endswith((".json", ".txt", ".model"))):
                    os.link(src, os.path.join(d, side))
        except OSError as e:
            print(json.dumps({"id": "RR-LOCAL-SKIP", "file": base, "skipped": f"hard link failed ({e.__class__.__name__}); not copied"}))
            continue
        linked[f] = f"{base}/{os.path.basename(f)}"
    else:
        dst = base + ".gguf"
        try:
            os.link(f, os.path.join(models, dst))
        except OSError as e:
            print(json.dumps({"id": "RR-LOCAL-SKIP", "file": base, "skipped": f"hard link failed ({e.__class__.__name__}); not copied"}))
            continue
        linked[f] = dst
    print(json.dumps({"model": base, "format": k, "gib": round(os.path.getsize(f) / 2**30, 2)}))


def convert_and_chat(S, tid, source, out):
    t0 = time.time()
    s, j = S.call("POST", "/v1/nexus/jobs/convert", {"source": source, "output_name": out + ".nxm", "policy": a.policy,
                                                     "format": "nxm-v2", "verify_digest": True}, timeout=600)
    if not H.check(tid + "a", s == 202, {"status": s, "body": j}):
        return
    rec = S.wait_job(j["job"]["id"], secs=6 * 3600)
    if not H.check(tid + "b", rec.get("state") == "completed",
                   {"state": rec.get("state"), "error": rec.get("error"), "seconds": round(time.time() - t0, 1)}):
        return
    body = {"model": out, "messages": [{"role": "user", "content": a.prompt}], "max_tokens": 32, "temperature": 0, "seed": 1}
    t1 = time.time()
    s, cj = S.call("POST", "/v1/chat/completions", body, token=False, timeout=3600)
    text = ((cj.get("choices") or [{}])[0].get("message") or {}).get("content", "") if s == 200 else ""
    H.check(tid + "c", s == 200 and len(text.strip()) > 0 and "<tok_" not in text,
            {"status": s, "text": text, "seconds": round(time.time() - t1, 1), "body": None if s == 200 else cj})


TOKEN = "test-token-local"
with H.Server(a.binary, 18795, token=TOKEN, models_dir=models) as S:
    for i, f in enumerate(a.convert, 1):
        f = os.path.abspath(f)
        if f in linked:
            out = re.sub(r"[^A-Za-z0-9._-]", "-", os.path.splitext(os.path.basename(linked[f]))[0] if "/" not in linked[f]
                         else linked[f].split("/")[0])[:40] + "-nxm"
            convert_and_chat(S, f"RR-LOCAL-C{i:02d}", linked[f], out)
    for i, (x, y) in enumerate(a.fuse, 1):
        x, y = os.path.abspath(x), os.path.abspath(y)
        if x not in linked or y not in linked:
            continue
        tid = f"RR-LOCAL-F{i:02d}"
        out = f"local-fuse-{i:02d}"
        src = [linked[x], linked[y]]
        src = [s if not s.endswith(".safetensors") else os.path.join(models, s) for s in src]
        t0 = time.time()
        s, j = S.call("POST", "/v1/nexus/jobs/fuse", {"method": "linear", "models": src, "weights": [0.5, 0.5],
                                                       "output_name": out, "confirmed": True,
                                                       "parent_licenses": ["NOASSERTION", "NOASSERTION"]}, timeout=600)
        if not H.check(tid + "a", s == 202, {"status": s, "body": j}):
            continue
        rec = S.wait_job(j["job"]["id"], secs=6 * 3600)
        _, res = S.call("GET", f"/v1/nexus/jobs/{j['job']['id']}/result")
        rep = res.get("report", {})
        if not H.check(tid + "b", rec.get("state") == "completed",
                       {"state": rec.get("state"), "error": rec.get("error"), "seconds": round(time.time() - t0, 1),
                        "mean_cosine_to_parents": rep.get("mean_cosine_to_parents"), "tensors": rep.get("tensors"),
                        "published": res.get("published")}):
            continue
        pub = (res.get("published") or {}).get("name")
        if pub:
            convert_and_chat(S, tid + "-nxm", pub, out + "-nxm")

shutil.rmtree(models, ignore_errors=True)  # removes only the links and the new outputs; originals are untouched
H.finish("live_local_models")
