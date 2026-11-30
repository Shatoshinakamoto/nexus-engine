#!/usr/bin/env python3 -I
"""tests/real/production/live_fuse_real.py -- real-model run of the fuse job (mock audit MA-05/MA-11). TEST TOOLING.

Purpose: start the release `nexus-runtime serve`, fuse REAL public models through `POST /v1/nexus/jobs/fuse`, convert
the fused models to `.nxm` with the normal convert job, then chat with them, so the whole Workshop path (fuse -> publish
-> convert -> chat) is proven on real weights, not synthetic ones.
  * GGUF: SmolLM2-135M-Instruct Q8_0 + Q4_K_M (two quantisations, k-quant dequantisation), linear 0.5/0.5.
  * safetensors: SmolLM2-135M-Instruct + SmolLM2-135M base (two different checkpoints), linear 0.5/0.5 and SLERP 0.3.
Inputs: argv[1] = nexus-runtime binary (release); NEXUS_REAL_MODELS holding smollm2-135m-instruct, smollm2-135m-base
and smollm2-135m-instruct-gguf (scripts/real/fetch_models.py). A missing model prints `skipped`, never a pass.
Outputs: one JSON line per check (RR-FUSE-nnn) plus the generated texts; exit 1 when a check fails.
Trust boundary: loopback port 18791, a temp models folder removed afterwards, no outside network, no secrets.
Dependencies: Python standard library.
"""
import json, os, shutil, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H

BIN = sys.argv[1]
ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
INSTR = os.path.join(ROOT, "smollm2-135m-instruct")
BASE = os.path.join(ROOT, "smollm2-135m-base")
GG = os.path.join(ROOT, "smollm2-135m-instruct-gguf")
need = [os.path.join(INSTR, "model.safetensors"), os.path.join(BASE, "model.safetensors"),
        os.path.join(GG, "SmolLM2-135M-Instruct-Q8_0.gguf"), os.path.join(GG, "SmolLM2-135M-Instruct-Q4_K_M.gguf")]
if not all(os.path.isfile(p) for p in need):
    print(json.dumps({"skipped": "real SmolLM2 models not fetched (scripts/real/fetch_models.py)"}))
    H.finish("live_fuse_real")

models = tempfile.mkdtemp(prefix="rr_fuse_models_")
for name in ("SmolLM2-135M-Instruct-Q8_0.gguf", "SmolLM2-135M-Instruct-Q4_K_M.gguf"):
    shutil.copyfile(os.path.join(GG, name), os.path.join(models, name))
for src, dst in ((INSTR, "smol-instruct"), (BASE, "smol-base")):
    shutil.copytree(src, os.path.join(models, dst))
TOKEN = "test-token-fuse"
PROMPT = "What is the capital of France? Answer in one word."


def fuse(S, tid, body, secs=1800):
    t0 = time.time()
    s, j = S.call("POST", "/v1/nexus/jobs/fuse", body, timeout=600)
    if not H.check(tid + "a", s == 202, {"status": s, "body": j}):
        return None
    jid = j["job"]["id"]
    rec = S.wait_job(jid, secs=secs)
    _, res = S.call("GET", f"/v1/nexus/jobs/{jid}/result")
    rep = res.get("report", {})
    H.check(tid + "b", rec.get("state") == "completed",
            {"state": rec.get("state"), "error": rec.get("error"), "seconds": round(time.time() - t0, 1),
             "caps": j.get("caps"), "report": rep, "published": res.get("published")})
    return res


def convert(S, tid, source, out):
    t0 = time.time()
    s, j = S.call("POST", "/v1/nexus/jobs/convert", {"source": source, "output_name": out, "policy": "q8_0",
                                                     "format": "nxm-v2", "verify_digest": True}, timeout=600)
    if not H.check(tid + "a", s == 202, {"status": s, "body": j}):
        return False
    rec = S.wait_job(j["job"]["id"], secs=1800)
    return H.check(tid + "b", rec.get("state") == "completed",
                   {"state": rec.get("state"), "error": rec.get("error"), "seconds": round(time.time() - t0, 1)})


def chat(S, tid, model, expect=None):
    body = {"model": model, "messages": [{"role": "user", "content": PROMPT}], "max_tokens": 24, "temperature": 0,
            "seed": 1}
    s, j = S.call("POST", "/v1/chat/completions", body, token=False, timeout=600)
    text = ((j.get("choices") or [{}])[0].get("message") or {}).get("content", "") if s == 200 else ""
    ok = s == 200 and len(text.strip()) > 0 and (expect is None or expect.lower() in text.lower())
    H.check(tid, ok, {"status": s, "model": model, "text": text, "expect": expect, "body": None if s == 200 else j})
    return text


with H.Server(BIN, 18791, token=TOKEN, models_dir=models) as S:
    # Reference: the original instruct model, converted the same way.
    if convert(S, "RR-FUSE-001", "smol-instruct/model.safetensors", "smol-instruct-ref.nxm"):
        chat(S, "RR-FUSE-002", "smol-instruct-ref", expect="Paris")

    # 1) GGUF + GGUF (Q8_0 + Q4_K_M of the same model): fused, converted, chatted.
    r = fuse(S, "RR-FUSE-010", {"method": "linear", "models": ["SmolLM2-135M-Instruct-Q8_0.gguf",
                                                                 "SmolLM2-135M-Instruct-Q4_K_M.gguf"],
                                 "weights": [0.5, 0.5], "output_name": "smol-q8q4", "confirmed": True,
                                 "parent_licenses": ["Apache-2.0", "Apache-2.0"]})
    if r:
        cos = r["report"].get("mean_cosine_to_parents") or [0]
        H.check("RR-FUSE-011", min(cos) > 0.99, {"mean_cosine_to_parents": cos})
        H.check("RR-FUSE-012", r.get("published", {}).get("ok") is True, r.get("published"))
        if convert(S, "RR-FUSE-013", "smol-q8q4.gguf", "smol-q8q4.nxm"):
            chat(S, "RR-FUSE-014", "smol-q8q4", expect="Paris")

    # 2) safetensors: instruct + base (two different checkpoints), linear 0.5/0.5 and SLERP t=0.3.
    for tid, method, w, out in (("RR-FUSE-020", "linear", [0.5, 0.5], "smol-ib-linear"),
                                ("RR-FUSE-030", "slerp", [0.7, 0.3], "smol-ib-slerp")):
        r = fuse(S, tid, {"method": method, "models": [os.path.join(models, "smol-instruct", "model.safetensors"),
                                                        os.path.join(models, "smol-base", "model.safetensors")],
                          "weights": w, "output_name": out, "confirmed": True,
                          "parent_licenses": ["Apache-2.0", "Apache-2.0"]})
        if r:
            pub = r.get("published", {})
            H.check(tid[:-1] + "1", pub.get("ok") is True and "config.json" in pub.get("sidecars", []), pub)
            if convert(S, tid[:-1] + "2", f"{out}/model.safetensors", f"{out}.nxm"):
                chat(S, tid[:-1] + "3", out)

shutil.rmtree(models, ignore_errors=True)
H.finish("live_fuse_real")
