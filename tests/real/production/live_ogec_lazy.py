#!/usr/bin/env python3 -I
"""tests/real/production/live_ogec_lazy.py -- OGEC-7: generator engines load on first use and are released when idle.
TEST TOOLING, not shipped.

Purpose: serve the release runtime with the REAL speech (Parler-TTS tiny), music (MusicGen small) and image
(SD-Turbo) weights and measure claim OGEC-C1 / goal OGEC-G4:
  1. an idle server with all three back ends installed holds none of them (status route, resident memory);
  2. per kind: first request (loads) vs second request (resident) time, resident memory while loaded;
  3. with NEXUS_GEN_IDLE_SECS=20 the engine is released after about 20-30 s idle, resident memory falls back, and
     /health answers quickly the whole time (text sessions never wait); the next request loads it again;
  4. with only the memory-pressure rule on (floor above the machine's memory) an engine is released, but not before
     it has been idle 30 s;
  5. an invalid NEXUS_GEN_IDLE_SECS falls back to 600 s; the status route needs the management token.
Inputs: argv[1] = nexus-runtime binary; NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models) holding
parler-tts-tiny, musicgen-small, sd-turbo, distilbert-nsfw-text, vit-nsfw-image. A missing model prints `skipped`.
Outputs: one JSON line per check (OGEC7-nnn) plus a `measure` line per kind; exit 1 when a check fails.
Trust boundary: loopback ports 18766-18768; temp model folders hold symlinks / copies and are removed afterwards.
Dependencies: Python standard library.
"""
import json, os, shutil, sys, tempfile, time
import urllib.request, urllib.error
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H

BIN = sys.argv[1]
ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
need = ["parler-tts-tiny", "musicgen-small", "sd-turbo", "distilbert-nsfw-text", "vit-nsfw-image"]
missing = [n for n in need if not os.path.isdir(os.path.join(ROOT, n))]
if missing:
    print(json.dumps({"skipped": f"missing models {missing}"}))
    H.finish("live_ogec_lazy")

TOKEN = "test-token-ogec7"
IDLE = 20


def make_models():
    m = tempfile.mkdtemp(prefix="ogec7_models_")
    for n in ("parler-tts-tiny", "musicgen-small", "sd-turbo"):
        os.symlink(os.path.join(ROOT, n), os.path.join(m, n))  # read-only use of the big files
    os.makedirs(os.path.join(m, "safety"))
    for n in ("distilbert-nsfw-text", "vit-nsfw-image"):
        shutil.copytree(os.path.join(ROOT, n), os.path.join(m, "safety", n))
    return m


def rss_mb(S):
    with open(f"/proc/{S.proc.pid}/status") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return round(int(line.split()[1]) / 1024, 1)
    return None


def raw_post(S, path, body, timeout=1500):
    rq = urllib.request.Request(S.base + path, data=json.dumps(body).encode(), method="POST",
                                headers={"content-type": "application/json", "authorization": "Bearer " + TOKEN})
    try:
        with urllib.request.urlopen(rq, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


REQUESTS = {
    # The stream route takes a seed, so both runs speak the same sample count (the OpenAI route samples freely).
    "speech-parler": ("/v1/nexus/speech/generate/stream", {"input": "Good morning.", "seed": 7}),
    "music-musicgen": ("/v1/nexus/audio/generate", {"task": "text-to-audio", "prompt": "calm solo piano melody",
                                                    "duration_secs": 2.0, "seed": 7}),
    "image-sd-turbo": ("/v1/nexus/image/generate", {"task": "text-to-image", "prompt": "a red apple on a wooden table",
                                                    "width": 64, "height": 64, "steps": 1, "seed": 7}),
}


def timed(S, kind):
    path, body = REQUESTS[kind]
    t = time.time()
    s, _ = raw_post(S, path, body)
    return s, round(time.time() - t, 2)


def status(S):
    s, j = S.call("GET", "/v1/nexus/generators")
    return {g["kind"]: g for g in j.get("generators", [])} if s == 200 else {}


def wait_release(S, kind, limit):
    """Polls until `kind` is unloaded; returns (seconds waited, worst /health time)."""
    t0, worst = time.time(), 0.0
    while time.time() - t0 < limit:
        h = time.time()
        urllib.request.urlopen(S.base + "/health", timeout=5).read()
        worst = max(worst, time.time() - h)
        if status(S).get(kind, {}).get("loaded") is False:
            return round(time.time() - t0, 1), round(worst, 3)
        time.sleep(1)
    return None, round(worst, 3)


models = make_models()
try:
    # --- 1-3: idle release ----------------------------------------------------------------------------------------
    with H.Server(BIN, 18766, token=TOKEN, models_dir=models,
                  extra_env={"NEXUS_GEN_IDLE_SECS": str(IDLE), "NEXUS_GEN_FREE_FLOOR_MB": "0"}) as S:
        time.sleep(2)
        st = status(S)
        idle_rss = rss_mb(S)
        H.check("OGEC7-001", st and all(g["loaded"] is False for g in st.values()),
                {"idle_rss_mb": idle_rss, "status": st})
        s, j = S.call("GET", "/v1/nexus/generators", token=False)
        H.check("OGEC7-002", s in (401, 403), {"status": s, "note": "status needs the management token"})
        for kind in ("speech-parler", "music-musicgen", "image-sd-turbo"):
            s1, t1 = timed(S, kind)
            s2, t2 = timed(S, kind)
            loaded_rss = rss_mb(S)
            waited, worst_health = wait_release(S, kind, IDLE + 40)
            time.sleep(2)
            released_rss = rss_mb(S)
            s3, t3 = timed(S, kind)
            m = {"kind": kind, "first_s": t1, "second_s": t2, "after_release_s": t3, "idle_rss_mb": idle_rss,
                 "loaded_rss_mb": loaded_rss, "released_rss_mb": released_rss, "release_after_s": waited,
                 "worst_health_s": worst_health, "statuses": [s1, s2, s3]}
            print(json.dumps({"measure": m}), flush=True)
            H.check(f"OGEC7-{kind}-ok", (s1, s2, s3) == (200, 200, 200), m)
            H.check(f"OGEC7-{kind}-second-faster", t2 < t1, m)
            H.check(f"OGEC7-{kind}-released", waited is not None and released_rss < loaded_rss, m)
            H.check(f"OGEC7-{kind}-health-fast", worst_health < 0.5, m)
            # Release the reloaded engine before the next kind so each measurement starts alone.
            wait_release(S, kind, IDLE + 40)
            time.sleep(2)  # the status flips when the slot is emptied; the drop and heap trim finish just after
            idle_rss = rss_mb(S)
        st = status(S)
        H.check("OGEC7-010", all(g["releases"] >= 2 for g in st.values() if g["kind"] != "image-sd2-multistep"),
                {"status": st})
    # --- 4: memory-pressure release only ---------------------------------------------------------------------------
    with H.Server(BIN, 18767, token=TOKEN, models_dir=models,
                  extra_env={"NEXUS_GEN_IDLE_SECS": "0", "NEXUS_GEN_FREE_FLOOR_MB": "1048576"}) as S:
        s, t = timed(S, "speech-parler")
        waited, worst = wait_release(S, "speech-parler", 70)
        H.check("OGEC7-020", s == 200 and waited is not None and waited >= 28,
                {"release_after_s": waited, "note": "pressure release waits for 30 s idle", "worst_health_s": worst})
    # --- 5: invalid value falls back to the default ----------------------------------------------------------------
    with H.Server(BIN, 18768, token=TOKEN, models_dir=models, extra_env={"NEXUS_GEN_IDLE_SECS": "ten minutes"}) as S:
        s, j = S.call("GET", "/v1/nexus/generators")
        H.check("OGEC7-030", s == 200 and j.get("policy", {}).get("idle_seconds") == 600, {"policy": j.get("policy")})
finally:
    shutil.rmtree(models, ignore_errors=True)  # symlinks are removed, not followed
H.finish("live_ogec_lazy")
