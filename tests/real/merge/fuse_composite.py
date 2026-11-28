#!/usr/bin/env python3 -I
"""tests/real/merge/fuse_composite.py -- REAL-RUN fuse/compose checks for workstream W3 (TEST TOOLING, not shipped).

Purpose: fuse a real text model (SmolLM2-135M-Instruct compiled to q8_0 .nexus) and a real embedding model
(all-MiniLM-L6-v2 safetensors) into one .nxm v2.1 composite with nexus-ollama, then check: verify passes, unpack returns
the original bytes (SHA-256 equal, no lock-in), remove/rollback change the generation and the blob count, a flipped byte
is detected AND makes the command exit non-zero, and an older copy is refused (anti-rollback).
Usage: fuse_composite.py <nexus-ollama> [models_root]. Output: JSON lines "RR-W3-2xx"; exit 0 iff all pass.
Trust boundary: model bytes untrusted; private mkdtemp scratch removed at the end; no network.
Dependencies: Python standard library.
"""
import hashlib, json, os, shutil, subprocess, sys, tempfile
N = sys.argv[1]; ROOT = sys.argv[2] if len(sys.argv) > 2 else os.path.expanduser("~/.cache/nexus-real-models")
SRC = f"{ROOT}/smollm2-135m-instruct/model.safetensors"; EMB = f"{ROOT}/all-minilm-l6-v2/model.safetensors"
t = tempfile.mkdtemp(prefix="rr_w3_fuse_"); ok = []
def chk(i, p, d): ok.append(bool(p)); print(json.dumps({"id": i, "pass": bool(p), "detail": d}, default=str))
def run(*a): return subprocess.run([N, *a], capture_output=True, text=True)
def sha(p): return hashlib.sha256(open(p, "rb").read()).hexdigest()
try:
    shutil.copy(f"{ROOT}/smollm2-135m-instruct/config.json", f"{t}/config.json")
    d = f"{t}/src"; os.makedirs(d); shutil.copy(SRC, d); shutil.copy(f"{t}/config.json", d)
    r = run("compile", f"{d}/model.safetensors", "--policy", "q8_0", "--format", "nexus-v1", "-o", f"{t}/text.nexus")
    chk("RR-W3-200:compile-text", r.returncode == 0, {})
    comps = [{"id": "text-lm", "name": "smollm2-q8", "role": "backbone", "format": "nexus-v1", "required": True, "view": None, "props": {}, "tag_record": None, "license": None, "source": {"packed-file": f"{t}/text.nexus"}},
             {"id": "embedder", "name": "minilm", "role": "data", "format": "safetensors", "required": False, "view": None, "props": {}, "tag_record": None, "license": None, "source": {"packed-file": EMB}}]
    json.dump(comps, open(f"{t}/comps.json", "w"))
    st = f"{t}/store"; os.makedirs(st)
    u = lambda n: f"{n:08x}-89ab-4cde-8f01-23456789abcd"
    r = run("composite-create", "-o", f"{t}/f.nxm", "--uuid", u(0xA1), "--components", f"{t}/comps.json", "--store", st)
    chk("RR-W3-201:create-two-components", r.returncode == 0 and '"components": 2' in r.stdout, {})
    r = run("composite-verify", f"{t}/f.nxm"); v = json.loads(r.stdout) if r.stdout else {}
    chk("RR-W3-202:verify-good-exit0", r.returncode == 0 and v.get("valid") is True and v.get("verified_blobs") == 2, {"verified_blobs": v.get("verified_blobs")})
    r = run("composite-unpack", f"{t}/f.nxm", "--output-dir", f"{t}/un", "--store", st)
    chk("RR-W3-203:unpack-bit-exact", r.returncode == 0 and sha(f"{t}/un/text-lm.nexus") == sha(f"{t}/text.nexus") and sha(f"{t}/un/embedder.safetensors") == sha(EMB), {})
    r = run("composite-remove", f"{t}/f.nxm", "--component-id", "embedder", "--store", st)
    v = json.loads(run("composite-verify", f"{t}/f.nxm").stdout)
    chk("RR-W3-204:remove-one-component", r.returncode == 0 and v["generation"] == 2 and v["verified_blobs"] == 1, {"generation": v["generation"], "blobs": v["verified_blobs"]})
    r = run("composite-rollback", f"{t}/f.nxm", "--store", st); v = json.loads(run("composite-verify", f"{t}/f.nxm").stdout)
    chk("RR-W3-205:rollback-restores-both", r.returncode == 0 and v["verified_blobs"] == 2, {"generation": v["generation"]})
    # Tamper: flip one byte inside the text blob of a fresh composite.
    run("composite-create", "-o", f"{t}/g.nxm", "--uuid", u(0xB2), "--components", f"{t}/comps.json", "--store", st)
    with open(f"{t}/g.nxm", "r+b") as f:
        f.seek(100_000_000); b = f.read(1); f.seek(100_000_000); f.write(bytes([b[0] ^ 0xFF]))
    r = run("composite-verify", f"{t}/g.nxm"); v = json.loads(r.stdout) if r.stdout.strip().startswith("{") else {}
    chk("RR-W3-206:flipped-byte-detected-and-nonzero-exit", v.get("valid") is False and r.returncode != 0, {"valid": v.get("valid"), "returncode": r.returncode})
    # Anti-rollback: an older generation of a composite whose store recorded a newer one is refused.
    import shutil as sh
    sh.copy(f"{t}/f.nxm", f"{t}/old.nxm")     # generation 3 snapshot
    run("composite-remove", f"{t}/f.nxm", "--component-id", "embedder", "--store", st)  # generation 4
    r = run("composite-verify", f"{t}/old.nxm", "--store", st)
    chk("RR-W3-207:older-generation-refused", r.returncode != 0 and "anti-rollback" in r.stderr, {"stderr": r.stderr.strip()[:120]})
finally:
    shutil.rmtree(t, ignore_errors=True)
sys.exit(0 if ok and all(ok) else 1)
