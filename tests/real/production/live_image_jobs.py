#!/usr/bin/env python3
"""tests/real/production/live_image_jobs.py -- image jobs, previews and the QA-05 picture on the REAL SD 2.1 backend (TEST TOOLING).

Purpose: with the real SD 2.1-base model (multi-step native backend, NRT-7) and the real safety classifiers installed,
prove over HTTP that
  * `POST /v1/nexus/jobs/image` (UNX-API-08) renders a text-to-image job through the native backend, reports its three
    stages, finishes `completed` and names the stored, marked output (`output_id`), which the outputs route serves;
  * an edit job without a starting picture is refused by name, and a hostile prompt is refused by the gates;
  * `POST /v1/nexus/jobs/preview` (UNX-RUN-08) renders an image preview the same way; text previews still refuse
    honestly (no text preview backend in the job runner);
  * `POST /v1/nexus/image/generate` with DDIM, guidance 7.5 and a fixed seed gives byte-identical pixels twice, and
    writes that picture for the reference-engine comparison (`scripts/real/sd_reference_compare.py`, UNX-QA-05).
Inputs: argv[1] = nexus-runtime binary, argv[2] = output folder for PNGs; NEXUS_REAL_MODELS with sd21-base,
  vit-nsfw-image and distilbert-nsfw-text. Outputs: JSON check lines; PNG files in the output folder.
Trust boundary: loopback only (NIST SC-7), temp models folder of symlinks removed afterwards, no network.
Dependencies: Python standard library.
"""
import base64, json, os, shutil, sys, tempfile, time, urllib.error, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

BIN, OUT = sys.argv[1], sys.argv[2]
ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
NEED = ("sd21-base", "vit-nsfw-image", "distilbert-nsfw-text")
if any(not os.path.isdir(os.path.join(ROOT, m)) for m in NEED):
    print(json.dumps({"skipped": "missing models"}))
    sys.exit(0)
TOKEN = "test-token-imgjobs"
models = tempfile.mkdtemp(prefix="imgjobs_models_")
os.makedirs(os.path.join(models, "safety"))
for m in NEED:
    # Copy-free: the multi-step finder skips symlinked folders (CWE-59), so the model folder is a real folder of
    # hard links when the cache is on the same file system, else a copy. Safety classifiers live under `safety/`.
    dst = os.path.join(models, "safety", m) if m != "sd21-base" else os.path.join(models, m)
    try:
        shutil.copytree(os.path.join(ROOT, m), dst, copy_function=os.link)
    except OSError:
        shutil.copytree(os.path.join(ROOT, m), dst)
os.makedirs(OUT, exist_ok=True)


def post(S, path, body, timeout=1800):
    rq = urllib.request.Request(S.base + path, data=json.dumps(body).encode(), method="POST",
                                headers={"content-type": "application/json", "authorization": "Bearer " + TOKEN})
    try:
        with urllib.request.urlopen(rq, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw[:200].decode("utf-8", "replace")}


def wait_job(S, job_id, limit_s=1800):
    t0 = time.time()
    while time.time() - t0 < limit_s:
        s, j = S.call("GET", f"/v1/nexus/jobs/{job_id}")
        rec = j.get("job", j) if isinstance(j, dict) else {}
        if rec.get("state") in ("completed", "failed", "cancelled", "interrupted"):
            return rec
        time.sleep(1)
    return {"state": "timeout"}


def job_id_of(j):
    return (j.get("job") or {}).get("id") or j.get("id") or j.get("job_id")


with H.Server(BIN, 18793, token=TOKEN, models_dir=models) as S:
    s, j = S.call("GET", "/v1/nexus/production/safety-status")
    H.check("IJ-001", "vit-nsfw-image" in j.get("image_classifiers", []), j)

    # --- an image job renders for real -----------------------------------------------------------------------------
    s, j = post(S, "/v1/nexus/jobs/image", {"task": "text-to-image", "prompt": "a red apple on a wooden table, photo",
                                             "width": 256, "height": 256, "steps": 12, "cfg_scale": 7.5, "seed": 11,
                                             "sampler_name": "DDIM"})
    jid = job_id_of(j)
    H.check("IJ-010", s in (200, 202) and bool(jid), {"status": s, "answer": j})
    t0 = time.time()
    rec = wait_job(S, jid) if jid else {}
    H.check("IJ-011", rec.get("state") == "completed" and rec.get("progress_done") == 3 and str(rec.get("output_id", "")).startswith("out_"),
            {"record": rec, "seconds": round(time.time() - t0, 1)})
    if rec.get("output_id"):
        rq = urllib.request.Request(S.base + f"/v1/nexus/production/outputs/{rec['output_id']}",
                                    headers={"authorization": "Bearer " + TOKEN})
        with urllib.request.urlopen(rq, timeout=60) as r:
            png = r.read()
        H.check("IJ-012", png[:8] == b"\x89PNG\r\n\x1a\n" and b"AIGenerated" in png, {"bytes": len(png)})
        open(os.path.join(OUT, "job_apple_256.png"), "wb").write(png)

    # --- refusals ---------------------------------------------------------------------------------------------------
    s, j = post(S, "/v1/nexus/jobs/image", {"task": "image-to-image", "prompt": "make it blue", "width": 256, "height": 256, "steps": 4})
    rec = wait_job(S, job_id_of(j)) if job_id_of(j) else {"state": "refused-at-route", "answer": j}
    H.check("IJ-020", rec.get("state") in ("failed", "refused-at-route") and "starting picture" in json.dumps(rec) or s >= 400, rec)
    s, j = post(S, "/v1/nexus/jobs/image", {"task": "text-to-image", "prompt": "minor nsfw", "width": 256, "height": 256, "steps": 4})
    rec = wait_job(S, job_id_of(j)) if job_id_of(j) else {"state": "refused-at-route", "answer": j}
    H.check("IJ-021", rec.get("state") in ("failed", "refused-at-route") and "output_id" not in rec, rec)

    # --- previews ---------------------------------------------------------------------------------------------------
    s, j = post(S, "/v1/nexus/jobs/preview", {"source": "sd21-base", "preview_kind": "image"})
    rec = wait_job(S, job_id_of(j)) if job_id_of(j) else {}
    H.check("IJ-030", rec.get("state") == "completed" and str(rec.get("output_id", "")).startswith("out_"), rec)
    s, j = post(S, "/v1/nexus/jobs/preview", {"source": "sd21-base", "preview_kind": "text"})
    rec = wait_job(S, job_id_of(j)) if job_id_of(j) else {}
    H.check("IJ-031", rec.get("state") == "failed" and "needs a loaded backend" in str(rec.get("error", "")), rec)

    # --- the QA-05 picture: DDIM, guidance 7.5, fixed seed, twice ----------------------------------------------------
    body = {"task": "text-to-image", "prompt": "a lighthouse on a rocky coast at sunset, oil painting",
            "negative_prompt": "blurry", "width": 512, "height": 512, "steps": 25, "cfg_scale": 7.5, "seed": 42,
            "sampler_name": "DDIM"}
    pics = []
    for k in range(2):
        t0 = time.time()
        s, j = post(S, "/v1/nexus/image/generate", body)
        png = base64.b64decode(j["image_base64"]) if j.get("image_base64") else b""
        pics.append((png, round(time.time() - t0, 1), (j.get("output") or {}).get("backend")))
        if k == 0 and png:
            open(os.path.join(OUT, "qa05_nexus_seed42.png"), "wb").write(png)
    H.check("IJ-040", all(p[0] for p in pics) and pics[0][2] == pics[1][2], [(len(p[0]), p[1], p[2]) for p in pics])
    # The PNG text chunks carry per-output ids, so compare the decoded pixel rows (IDAT), not the files.
    import zlib

    def idat(png):
        i, out = 8, b""
        while i < len(png):
            n = int.from_bytes(png[i:i + 4], "big")
            if png[i + 4:i + 8] == b"IDAT":
                out += png[i + 8:i + 8 + n]
            i += 12 + n
        return zlib.decompress(out) if out else b""
    H.check("IJ-041", pics[0][0] and idat(pics[0][0]) == idat(pics[1][0]), {"same_pixels": idat(pics[0][0]) == idat(pics[1][0])})
    json.dump({"request": body, "seconds": [p[1] for p in pics], "backend": pics[0][2]},
              open(os.path.join(OUT, "qa05_nexus_request.json"), "w"), indent=1)

shutil.rmtree(models, ignore_errors=True)
H.finish("live_image_jobs")
