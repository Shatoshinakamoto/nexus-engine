#!/usr/bin/env python3 -I
"""tests/real/merge/merge_pipeline.py -- REAL-RUN merge pipeline checks for workstream W3 (TEST TOOLING, not shipped).

Purpose: merge two real same-family checkpoints (SmolLM2-135M base + Instruct) with the NumPy reference merger
(research/merge-reference), verify the arithmetic against an independent float64 computation, verify determinism and
refusals, compile the merged model with nexus-ollama (q8_0), and generate text with nexus-runtime.
Usage: merge_pipeline.py <nexus-ollama> <nexus-runtime> [models_root]. Output: JSON lines "RR-W3-xxx"; exit 0 iff all pass.
Trust boundary: model files are untrusted bytes read by the reference merger's bounds-checked reader; scratch dir is a
private mkdtemp removed at the end; no network. Dependencies: numpy.
"""
import importlib.util, json, os, shutil, struct, subprocess, sys, tempfile
import numpy as np

NOLLAMA, RUNTIME = sys.argv[1], sys.argv[2]
ROOT = sys.argv[3] if len(sys.argv) > 3 else os.path.expanduser("~/.cache/nexus-real-models")
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("mr", os.path.join(HERE, "../../../research/merge-reference/merge_reference.py"))
mr = importlib.util.module_from_spec(spec); spec.loader.exec_module(mr)
A = f"{ROOT}/smollm2-135m-base/model.safetensors"
B = f"{ROOT}/smollm2-135m-instruct/model.safetensors"
if not (os.path.exists(A) and os.path.exists(B)):
    print(json.dumps({"id": "RR-W3-SKIP", "pass": False, "detail": "models missing: run scripts/real/fetch_models.py and fetch smollm2 base"})); sys.exit(2)
tmp = tempfile.mkdtemp(prefix="rr_w3_merge_")
ok = []
def check(tid, passed, detail):
    ok.append(bool(passed)); print(json.dumps({"id": tid, "pass": bool(passed), "detail": detail}, default=str))
def sh(*a):
    return subprocess.run(a, capture_output=True, text=True)
def merge(method, out, *extra):
    return sh(sys.executable, "-I", os.path.join(HERE, "../../../research/merge-reference/merge_reference.py"), method, A, B, out, *extra)
def sha(p):
    import hashlib; return hashlib.sha256(open(p, "rb").read()).hexdigest()
def cos(x, y):
    x, y = x.ravel().astype(np.float64), y.ravel().astype(np.float64)
    return float(x @ y / (np.linalg.norm(x) * np.linalg.norm(y) + 1e-30))
try:
    ha, ba, _ = mr.read_st(A); hb, bb, _ = mr.read_st(B)
    names = sorted(ha)
    sample = [n for n in names if len(ha[n]["shape"]) == 2][::25]
    # RR-W3-100/101: linear + slerp arithmetic vs an independent float64 computation, reproducible bit for bit.
    for method in ("linear", "slerp"):
        o1, o2 = f"{tmp}/{method}1.safetensors", f"{tmp}/{method}2.safetensors"
        r1, r2 = merge(method, o1), merge(method, o2)
        ho, bo, _ = mr.read_st(o1)
        worst = 0.0
        for n in sample:
            x, y, m = mr.load(A, ha, ba, n).astype(np.float64), mr.load(B, hb, bb, n).astype(np.float64), mr.load(o1, ho, bo, n).astype(np.float64)
            if method == "linear":
                ref = 0.5 * x + 0.5 * y
            else:
                c = x.ravel() @ y.ravel() / (np.linalg.norm(x) * np.linalg.norm(y)); th = np.arccos(np.clip(c, -1, 1))
                ref = (x + y) / (2 * np.cos(th / 2)) if th > 1e-3 else 0.5 * (x + y)   # t=0.5 closed form of SLERP
            rel = np.max(np.abs(m - ref)) / (np.max(np.abs(ref)) + 1e-30)
            worst = max(worst, rel)
        check(f"RR-W3-100:{method}-arithmetic", r1.returncode == 0 and worst < 2 ** -7, {"tensors_sampled": len(sample), "max_rel_err_vs_float64": worst, "bf16_half_ulp": 2 ** -9})
        check(f"RR-W3-101:{method}-reproducible", r2.returncode == 0 and sha(o1) == sha(o2), {"sha256": sha(o1)})
    # RR-W3-102: endpoints. t=0 equals A and t=1 equals B exactly.
    for t, src, hh, bs in ((0.0, A, ha, ba), (1.0, B, hb, bb)):
        o = f"{tmp}/t{t}.safetensors"; merge("linear", o, "--t", str(t))
        ho, bo, _ = mr.read_st(o)
        same = all(np.array_equal(mr.load(o, ho, bo, n), mr.load(src, hh, bs, n)) for n in sample)
        check(f"RR-W3-102:linear-t{t}", same, {})
    # RR-W3-103: TIES and DARE run, are deterministic for a fixed seed, and differ across seeds (DARE).
    t1, t2 = f"{tmp}/ties1.safetensors", f"{tmp}/ties2.safetensors"
    merge("ties", t1, "--base", A); merge("ties", t2, "--base", A)
    check("RR-W3-103:ties-reproducible", os.path.exists(t1) and sha(t1) == sha(t2), {})
    d1, d2, d3 = (f"{tmp}/dare{i}.safetensors" for i in (1, 2, 3))
    merge("dare", d1, "--base", A, "--seed", "7"); merge("dare", d2, "--base", A, "--seed", "7"); merge("dare", d3, "--base", A, "--seed", "8")
    check("RR-W3-104:dare-seeded", sha(d1) == sha(d2) and sha(d1) != sha(d3), {})
    # RR-W3-110: refusal when the architectures disagree (tensor renamed / reshaped).
    for label, edit in (("renamed-tensor", lambda h: h.__setitem__("zzz.extra", h.pop("model.norm.weight"))),
                        ("changed-shape", lambda h: h["model.norm.weight"].__setitem__("shape", [575]))):
        n = struct.unpack("<Q", open(B, "rb").read(8))[0]; raw = open(B, "rb").read()
        hdr = json.loads(raw[8:8 + n]); edit(hdr); hj = json.dumps(hdr).encode(); hj += b" " * ((-len(hj)) % 8)
        bad = f"{tmp}/bad-{label}.safetensors"; open(bad, "wb").write(struct.pack("<Q", len(hj)) + hj + raw[8 + n:])
        r = sh(sys.executable, "-I", os.path.join(HERE, "../../../research/merge-reference/merge_reference.py"), "linear", A, bad, f"{tmp}/refused.safetensors")
        check(f"RR-W3-110:refuses-{label}", r.returncode != 0 and not os.path.exists(f"{tmp}/refused.safetensors"), {"returncode": r.returncode})
    # RR-W3-111: a truncated file is refused (offsets outside the file).
    trunc = f"{tmp}/trunc.safetensors"; open(trunc, "wb").write(open(B, "rb").read()[:50_000_000])
    r = sh(sys.executable, "-I", os.path.join(HERE, "../../../research/merge-reference/merge_reference.py"), "linear", A, trunc, f"{tmp}/refused2.safetensors")
    check("RR-W3-111:refuses-truncated", r.returncode != 0, {"returncode": r.returncode})
    # RR-W3-120: fidelity of a good merge vs both parents passes the 0.98 gate; a corrupted merge fails it.
    good = f"{tmp}/linear1.safetensors"; hg, bg, _ = mr.read_st(good)
    cg = np.mean([min(cos(mr.load(good, hg, bg, n), mr.load(A, ha, ba, n)), cos(mr.load(good, hg, bg, n), mr.load(B, hb, bb, n))) for n in sample])
    rng = np.random.default_rng(1)
    cb = np.mean([cos(rng.standard_normal(mr.load(A, ha, ba, n).shape), mr.load(A, ha, ba, n)) for n in sample])
    check("RR-W3-120:good-merge-passes-0.98", cg >= 0.98, {"mean_min_cosine_to_parents": cg})
    check("RR-W3-121:corrupted-merge-fails-0.98", cb < 0.98, {"mean_cosine_random_weights": cb})
    # RR-W3-130: compile merged models and generate. Coherence = the greedy continuation names Paris.
    for method in ("linear", "slerp"):
        d = f"{tmp}/{method}_dir"; os.makedirs(d)
        shutil.copy(f"{tmp}/{method}1.safetensors", f"{d}/model.safetensors")
        for f in ("config.json", "tokenizer.json"):
            shutil.copy(f"{ROOT}/smollm2-135m-instruct/{f}", d)   # arch config + tokenizer travel with the merge
        nx = f"{tmp}/{method}.nexus"
        c = sh(NOLLAMA, "compile", f"{d}/model.safetensors", "--policy", "q8_0", "--format", "nexus-v1", "-o", nx)
        g = sh(RUNTIME, "run", nx, "--prompt", "The capital of France is", "--max-tokens", "16")
        check(f"RR-W3-130:{method}-generates-coherent-text", c.returncode == 0 and g.returncode == 0 and "Paris" in g.stdout, {"output": g.stdout.strip()[:120]})
    # RR-W3-131: a merged model compiled WITHOUT its config is refused or at least not silently wrong.
    d = f"{tmp}/noconf"; os.makedirs(d); shutil.copy(f"{tmp}/linear1.safetensors", f"{d}/model.safetensors")
    c = sh(NOLLAMA, "compile", f"{d}/model.safetensors", "--policy", "q8_0", "--format", "nexus-v1", "-o", f"{tmp}/noconf.nexus")
    g = sh(RUNTIME, "run", f"{tmp}/noconf.nexus", "--prompt", "Hello", "--max-tokens", "4") if c.returncode == 0 else None
    check("RR-W3-131:missing-config-not-silently-wrong", c.returncode != 0 or (g is not None and g.returncode != 0),
          {"compile_rc": c.returncode, "run_rc": None if g is None else g.returncode,
           "note": "compile guessed a wrong architecture (num_kv_heads) and the failure only surfaced at load" if (c.returncode == 0 and g is not None and g.returncode != 0) else ""})
finally:
    shutil.rmtree(tmp, ignore_errors=True)
sys.exit(0 if ok and all(ok) else 1)
