#!/usr/bin/env python3 -I
"""tests/real/production/live_local_models.py -- convert and fuse the models already installed on a machine. TEST TOOLING.

Purpose: the owner asked that convert and fuse be proven on the model files they have installed (Ollama, LM Studio,
Hugging Face downloads), not only on the small pinned test models. This script hands those files, by absolute path and
read-only, to a throw-away `nexus-runtime serve` whose models folder (outputs only) is a temp folder, then:
  * converts each to `.nxm` with the normal convert job and asks it a question (RR-LOCAL-Cnn),
  * fuses each given pair with the normal fuse job (linear 0.5/0.5), converts the result and asks it too (RR-LOCAL-Fnn).
Inputs: argv[1] = nexus-runtime binary; `--convert FILE...` and `--fuse A B` (repeatable); each FILE is an absolute
path to a GGUF / safetensors file (an Ollama blob may be passed with `--name NAME=PATH` to give it a readable name).
`--scan-ollama DIR` and `--scan-lmstudio DIR` add every local model found there (Ollama cloud models and LM Studio
vision projectors are reported and skipped; `--max-gib` skips larger files). `--tmp` puts the outputs on a chosen
drive (owner rule 2026-11-29: PC runs keep outputs on A:, never on the Windows drive C:).
Outputs: one JSON line per check; exit 1 when a check fails. Model names and sizes are printed; paths are not.
Trust boundary: loopback port 18795, the temp folder is removed afterwards (only new outputs live there; the
originals are opened read-only by the server and never written, linked or copied), no outside network, no secrets.
Nothing is installed.
Dependencies: Python standard library.
"""
import argparse, json, os, re, shutil, sys, tempfile, time
# Runs take hours: write each JSON line as soon as it exists, also when stdout is redirected to a file (PC run
# 2026-11-30 saw results arrive in bursts because of block buffering).
sys.stdout.reconfigure(line_buffering=True)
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
ap.add_argument("--scan-ollama", help="Ollama models folder: add every local model (cloud models are skipped)")
ap.add_argument("--scan-lmstudio", help="LM Studio models folder: add every GGUF / safetensors model")
ap.add_argument("--server-log", help="write the runtime server's stderr (converter notes, integrity retries) to this new file")
ap.add_argument("--max-gib", type=float, default=0, help="skip files larger than this (0 = no limit)")
a = ap.parse_args()

SAFE = re.compile(r"[^A-Za-z0-9._-]+")
names = {}
for item in a.name:
    n, _, p = item.partition("=")
    names[os.path.abspath(p)] = SAFE.sub("-", n).strip("-")[:48] or "model"

def scan_ollama(root):
    """Yields (name, blob path) for each local Ollama model; prints a skip line for cloud models (MA-26)."""
    man = os.path.join(root, "manifests")
    for dirpath, _dirs, fnames in os.walk(man):
        for tag in sorted(fnames):
            rel = os.path.relpath(os.path.join(dirpath, tag), man).replace(os.sep, "/").split("/")
            if len(rel) != 4:
                continue
            ref = (rel[2] if rel[:2] == ["registry.ollama.ai", "library"] else "/".join(rel[1:3])) + ":" + tag
            try:
                with open(os.path.join(dirpath, tag), encoding="utf-8") as fh:
                    m = json.load(fh)
                cfg = {}
                if (m.get("config") or {}).get("digest"):
                    cp = os.path.join(root, "blobs", m["config"]["digest"].replace(":", "-"))
                    if os.path.isfile(cp) and os.path.getsize(cp) < 1 << 20:
                        with open(cp, encoding="utf-8") as fh:
                            cfg = json.load(fh)
            except (OSError, ValueError):
                print(json.dumps({"id": "RR-LOCAL-SKIP", "file": ref, "skipped": "unreadable manifest"}))
                continue
            # Cloud manifests may write "layers": null (seen on the owner's PC), so `or []`.
            layer = next((x for x in (m.get("layers") or []) if x.get("mediaType") == "application/vnd.ollama.image.model"), None)
            if layer is None and (cfg.get("remote_host") or cfg.get("remote_model") or tag == "cloud" or tag.endswith("-cloud")):
                print(json.dumps({"id": "RR-LOCAL-SKIP", "file": ref, "skipped": "Ollama cloud model (no local weights)"}))
                continue
            if layer is None:
                continue
            blob = os.path.join(root, "blobs", layer["digest"].replace(":", "-"))
            if not os.path.isfile(blob):
                print(json.dumps({"id": "RR-LOCAL-SKIP", "file": ref, "skipped": "weights blob missing"}))
                continue
            yield ref, blob


def scan_lmstudio(root):
    """Yields (name, path) for LM Studio GGUF files (projectors skipped) and safetensors folders (MA-27)."""
    for pub in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        for repo in sorted(os.listdir(os.path.join(root, pub))) if os.path.isdir(os.path.join(root, pub)) else []:
            d = os.path.join(root, pub, repo)
            if not os.path.isdir(d) or os.path.islink(d):
                continue
            names = sorted(os.listdir(d))
            for n in names:
                if n.lower().endswith(".gguf"):
                    if n.lower().startswith("mmproj"):
                        print(json.dumps({"id": "RR-LOCAL-SKIP", "file": f"{pub}/{repo}/{n}", "skipped": "vision projector, not a language model"}))
                        continue
                    yield f"lms-{repo}-{os.path.splitext(n)[0]}", os.path.join(d, n)
            st = [n for n in names if n.endswith(".safetensors")]
            if "config.json" in names and len(st) == 1:
                yield f"lms-{repo}", os.path.join(d, st[0])


for root, scan in ((a.scan_ollama, scan_ollama), (a.scan_lmstudio, scan_lmstudio)):
    if root:
        for ref, path in scan(root):
            names[os.path.abspath(path)] = SAFE.sub("-", ref).strip("-")[:48] or "model"
            a.convert.append(path)

files = list(dict.fromkeys([os.path.abspath(f) for f in a.convert] + [os.path.abspath(f) for pair in a.fuse for f in pair]))
if not files:
    print(json.dumps({"skipped": "no --convert, --fuse or scanned files"}))
    sys.exit(3)

models = tempfile.mkdtemp(prefix="rr_local_models_", dir=a.tmp)
linked = {}  # abs path -> (source given to the server, readable base name)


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
    gib = os.path.getsize(f) / 2**30
    if a.max_gib and gib > a.max_gib:
        print(json.dumps({"id": "RR-LOCAL-SKIP", "file": base, "skipped": f"larger than --max-gib ({gib:.1f} GiB)"}))
        continue
    # SECURITY: the original is passed by absolute path and only read (CWE-732): no link, no copy, no write.
    linked[f] = (f, base)
    print(json.dumps({"model": base, "format": k, "gib": round(gib, 2)}))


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
with H.Server(a.binary, 18795, token=TOKEN, models_dir=models, stderr_path=a.server_log) as S:
    for i, f in enumerate(a.convert, 1):
        f = os.path.abspath(f)
        if f in linked:
            src, base = linked[f]
            convert_and_chat(S, f"RR-LOCAL-C{i:02d}", src, base[:40] + "-nxm")
    for i, (x, y) in enumerate(a.fuse, 1):
        x, y = os.path.abspath(x), os.path.abspath(y)
        if x not in linked or y not in linked:
            continue
        tid = f"RR-LOCAL-F{i:02d}"
        out = f"local-fuse-{i:02d}"
        src = [linked[x][0], linked[y][0]]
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

shutil.rmtree(models, ignore_errors=True)  # removes only the new outputs; originals were never written
H.finish("live_local_models")
