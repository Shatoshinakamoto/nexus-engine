#!/usr/bin/env python3
"""tests/real/production/live_video_gen.py -- native video generation end to end (UNX-RUN-10 / UNX-API-09; TEST TOOLING).

Purpose: prove that `POST /v1/nexus/video/generate` and `POST /v1/nexus/jobs/video` render real clips natively with
  the SD 2.1 multi-step folder and the Text2Video-Zero method (cross-frame attention + latent motion), that every clip
  carries the provenance mark, that the frames show the prompt (independent Hugging Face CLIP scoring) and hang
  together over time (frame-to-frame change far below two independent pictures), that image-to-video starts from the
  client's picture and needs a consent, and that limits and bad input are refused by name.
How: a throw-away server over a models folder with sd21-base and the safety classifiers. Clips are saved to --work;
  scoring runs `scripts/real/video_clip_score.py` with --score-python (a venv with torch/transformers/Pillow).
Inputs: --bin, --models-dir, --work, --clip-dir, --score-python, --init-png.
Outputs: JSON lines (checks), --out JSON with the measured numbers.
Trust boundary: loopback only (NIST SC-7). Dependencies: Python standard library (+ the scoring venv).
"""
import argparse, base64, hashlib, json, os, subprocess, sys, time, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--bin", required=True)
ap.add_argument("--models-dir", required=True)
ap.add_argument("--work", required=True)
ap.add_argument("--clip-dir", required=True)
ap.add_argument("--score-python", required=True)
ap.add_argument("--init-png", required=True)
ap.add_argument("--port", type=int, default=18861)
ap.add_argument("--out")
args = ap.parse_args()
os.makedirs(args.work, exist_ok=True)
TOKEN = "vg-test-" + os.urandom(8).hex()
CONSENT = "consent-" + os.urandom(16).hex()
summary = {}


def save(name, j):
    p = os.path.join(args.work, name + ".gif")
    open(p, "wb").write(base64.b64decode(j["video_base64"]))
    return p


with H.Server(args.bin, args.port, token=TOKEN, models_dir=args.models_dir) as S:
    P1 = "a red sports car driving along a coastal road, sunny day, photo"
    body = {"task": "text-to-video", "prompt": P1, "width": 256, "height": 256, "frames": 8, "steps": 20,
            "cfg_scale": 7.5, "seed": 7, "fps": 4}
    t = time.time()
    st, j = S.call("POST", "/v1/nexus/video/generate", body, timeout=3600)
    secs1 = round(time.time() - t, 1)
    ok = st == 200 and j.get("ok") is True
    g1 = save("t2v_car", j) if ok else None
    gif = base64.b64decode(j["video_base64"]) if ok else b""
    H.check("VG-001", ok and j.get("frames") == 8 and gif[:6] == b"GIF89a",
            {"status": st, "frames": j.get("frames"), "seconds": secs1, "report": j.get("report"),
             "refused": j.get("refused"), "bytes": len(gif)})
    H.check("VG-002", ok and j["output"].get("provenance") == "marked" and b"NEXUSMRK1.0" in gif
            and b"AI-generated video" in gif and j["output"]["output_sha256"] == hashlib.sha256(gif).hexdigest(),
            {"output": j.get("output")})
    # The stored file is served as image/gif with its mark.
    if ok:
        req = urllib.request.Request(S.base + "/v1/nexus/production/outputs/" + j["output"]["id"],
                                     headers={"authorization": "Bearer " + TOKEN})
        with urllib.request.urlopen(req, timeout=60) as r:
            ctype, served = r.headers.get("content-type"), r.read()
        H.check("VG-003", ctype == "image/gif" and served == gif, {"content_type": ctype, "same_bytes": served == gif})
    summary["t2v"] = {"seconds": secs1, "temporal_change_server": j.get("temporal_change"), "report": j.get("report")}

    # A second prompt, and two independent pictures of the first prompt for the temporal baseline.
    P2 = "a snowy mountain landscape with pine trees, photo"
    st2, j2 = S.call("POST", "/v1/nexus/video/generate", {**body, "prompt": P2, "seed": 11, "frames": 6, "motion_bucket_id": 255},
                     timeout=3600)
    g2 = save("t2v_mountain", j2) if st2 == 200 else None
    pics, pic_status = [], []
    for seed in (7, 8):
        s, jp = S.call("POST", "/v1/nexus/image/generate",
                       {"task": "text-to-image", "prompt": P1, "width": 256, "height": 256, "steps": 20, "seed": seed,
                        "cfg_scale": 7.5, "sampler_name": "DDIM"}, timeout=1800)
        pic_status.append(s if s != 200 else bool(jp.get("image_base64")))
        if s == 200 and jp.get("image_base64"):
            p = os.path.join(args.work, f"pic_{seed}.png")
            open(p, "wb").write(base64.b64decode(jp["image_base64"]))
            pics.append(p)
    H.check("VG-004", st2 == 200 and len(pics) == 2, {"second_clip": st2, "pictures": len(pics), "picture_status": pic_status,
                                                          "refused": j2.get("refused")})

    # Image-to-video: upload a picture (digest-keyed), consent needed.
    data = open(args.init_png, "rb").read()
    digest = hashlib.sha256(data).hexdigest()
    s, up = S.call("POST", "/v1/nexus/media/upload", raw=data, headers={"content-type": "image/png"}, timeout=60)
    handle = up.get("sha256") or up.get("digest") or digest
    i2v = {"task": "image-text-to-video", "prompt": "a lighthouse on a cliff by the sea, photo", "width": 256,
           "height": 256, "frames": 6, "steps": 20, "cfg_scale": 7.5, "seed": 3, "fps": 4, "strength": 0.35,
           "init_image_handle": handle, "motion_bucket_id": 127}
    s0, j0 = S.call("POST", "/v1/nexus/video/generate", i2v, timeout=600)
    H.check("VG-010", s0 == 403 and "consent-required" in str(j0.get("refused")), {"status": s0, "body": j0})
    s, jc = S.call("POST", "/v1/nexus/media/consent", {"id": CONSENT, "subject": "Owner of the photo",
                   "purpose": "animate the user's own picture", "scope": "face-identity", "granted_date": "2026-12-08",
                   "written": True})
    st3, j3 = S.call("POST", "/v1/nexus/video/generate", {**i2v, "consent_id": CONSENT}, timeout=3600)
    g3 = save("i2v_lighthouse", j3) if st3 == 200 else None
    H.check("VG-011", up.get("sha256", digest) == digest and st3 == 200 and j3.get("frames") == 6
            and j3["output"].get("consent_id") == CONSENT,
            {"upload": up, "consent": jc.get("ok"), "status": st3, "refused": j3.get("refused"), "report": j3.get("report")})
    st4, j4 = S.call("POST", "/v1/nexus/video/generate", {**i2v, "consent_id": CONSENT, "init_image_handle": "a" * 64})
    H.check("VG-012", st4 == 404 and "init-handle-not-found" in str(j4.get("refused")), {"status": st4, "body": j4})

    # Refusals by name (before any render).
    cases = [({**body, "frames": 17}, 400, "frames-out-of-range"),
             ({**body, "width": 576, "height": 576}, 400, "size-out-of-range"),
             ({**body, "width": 512, "height": 512, "frames": 16}, 400, "video-too-large"),
             ({**body, "steps": 3}, 400, "steps-out-of-range"),
             ({**body, "fps": 60}, None, "fps"),
             ({**body, "strength": 2.0}, None, "strength-out-of-range"),
             ({**body, "task": "text-to-video", "init_image_handle": "b" * 64}, None, "init-handle-not-allowed")]
    got = []
    for b, want_status, want in cases:
        s, jr = S.call("POST", "/v1/nexus/video/generate", b, timeout=60)
        got.append({"status": s, "body": str(jr)[:160], "ok": s >= 400 and want in json.dumps(jr)
                    and (want_status is None or s == want_status)})
    H.check("VG-020", all(g["ok"] for g in got), {"cases": got})

    # The job route renders too (small clip) and records the output id.
    s, jj = S.call("POST", "/v1/nexus/jobs/video", {"task": "text-to-video", "prompt": "a sailing boat on a calm lake",
                                                    "width": 128, "height": 128, "frames": 4, "steps": 10, "seed": 5})
    jid = (jj.get("job") or {}).get("id")
    rec = S.wait_job(jid, secs=1800) if jid else {}
    H.check("VG-030", s == 202 and rec.get("state") in ("completed", "succeeded") and str(rec.get("output_id") or
            json.dumps(rec)).count("out_") >= 1, {"status": s, "job": rec})

# Independent scoring (Hugging Face CLIP + Pillow).
DECOYS = ["a bowl of fruit on a kitchen table", "a cat sleeping on a sofa", "a city street at night"]
jobs = [{"name": "t2v_car", "gif": g1, "prompt": P1, "decoys": DECOYS + [P2]},
        {"name": "t2v_mountain", "gif": g2, "prompt": P2, "decoys": DECOYS + [P1]},
        {"name": "i2v_lighthouse", "gif": g3, "prompt": i2v["prompt"], "decoys": DECOYS, "reference_png": args.init_png,
         "unrelated_pngs": pics[:1]}]
jobs = [x for x in jobs if x["gif"]]
jp = os.path.join(args.work, "score_job.json")
json.dump(jobs, open(jp, "w"))
# Baseline: two independent pictures of the car prompt (what "no temporal consistency" looks like).
json.dump(pics, open(jp + ".baseline", "w"))
res = subprocess.run([args.score_python, "-I", os.path.join(os.path.dirname(__file__), "..", "..", "..", "scripts", "real",
                      "video_clip_score.py"), "--clip-dir", args.clip_dir, "--job", jp], capture_output=True, text=True)
scores = json.loads(res.stdout) if res.returncode == 0 else []
by = {s["name"]: s for s in scores}
base = by.get("baseline_independent_pictures", {})
car = by.get("t2v_car", {})
H.check("VG-040", all(by.get(n, {}).get("own_beats_decoys") and all(by[n]["own_beats_decoys"]) for n in ("t2v_car", "t2v_mountain", "i2v_lighthouse")),
        {"scores": scores, "stderr": res.stderr[-300:] if res.returncode else ""})
# Coherent motion: dither-free change well below two independent pictures, above a frozen clip; and the CLIP
# content similarity between neighbouring frames above that of two independent pictures.
H.check("VG-041", base.get("change_small") is not None and car.get("frame_change_small_mean") is not None
        and 0.5 < car["frame_change_small_mean"] < 0.6 * base["change_small"]
        and car.get("frame_clip_cos_mean", 0) > base.get("clip_cos", 1),
        {"clip_change_small": car.get("frame_change_small_mean"), "pictures_change_small": base.get("change_small"),
         "clip_neighbour_cos": car.get("frame_clip_cos_mean"), "pictures_cos": base.get("clip_cos")})
li = by.get("i2v_lighthouse", {})
# Image-to-video keeps the client's picture: its first frame is closer (CLIP) to the reference than an unrelated
# render is, and its dither-free difference to the reference is below the independent-pictures change.
H.check("VG-042", li.get("first_frame_ref_clip_cos") is not None and li.get("unrelated_ref_clip_cos")
        and li["first_frame_ref_clip_cos"] > li["unrelated_ref_clip_cos"][0] + 0.1
        and base.get("change_small") and li["first_frame_vs_reference_small"] < 0.6 * base["change_small"],
        {"ref_cos": li.get("first_frame_ref_clip_cos"), "unrelated_cos": li.get("unrelated_ref_clip_cos"),
         "ref_change_small": li.get("first_frame_vs_reference_small"), "pictures_change_small": base.get("change_small")})
summary.update({"scores": scores})
if args.out:
    json.dump(summary, open(args.out, "w"), indent=1, default=str)
H.finish("live_video_gen")
