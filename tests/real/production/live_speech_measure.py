#!/usr/bin/env python3
"""tests/real/production/live_speech_measure.py -- UNX-QA-04 speech measures on public sample sets (TEST TOOLING, not shipped).

Purpose: publish real speech numbers through the runtime's own protocol (`GET /v1/nexus/speech/protocol`,
`POST /v1/nexus/speech/reports`):
  * speech-to-text on `librispeech-test-clean` (all utterances, or `--stt-limit` of them): every FLAC clip is converted
    to 16 kHz mono WAV with ffmpeg (test tooling only, list arguments, no shell), sent to the OpenAI-shaped
    `POST /v1/audio/transcriptions` route (native candle Whisper), and scored with the runtime's own Levenshtein scorer
    (`POST /v1/nexus/speech/score`, `UNX-RUN-06`). Published: corpus WER and CER (total edits / total reference
    words or characters), plus the real-time factor in the results file.
  * text-to-speech on `ljspeech-1.1` transcripts (the first `--tts-limit` rows): `POST /v1/audio/speech` (native VITS
    voice, OGEC-6c), timed for the real-time factor (RTF = synthesis seconds / audio seconds), the streaming route
    `POST /v1/nexus/speech/generate/stream` timed for time to first audio (TTFA), and the clip transcribed back through
    Whisper for a round-trip intelligibility WER.
Inputs: argv: --bin <nexus-runtime>, --librispeech <folder with LibriSpeech/test-clean>, --ljspeech-rows <JSON lines
  of {id, text}>; NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models) with whisper-tiny, vits-ljs and
  distilbert-nsfw-text. Outputs: JSON lines per check on stdout and `--out` results JSON (per-utterance numbers).
Trust boundary: loopback only (NIST SC-7); the dataset files are public and read only; ffmpeg runs with fixed list
  arguments on files this script names (CWE-78); temp folders removed afterwards.
Security: no secrets (a throw-away management token for the protected report route); transcripts are public text.
Dependencies: Python standard library, ffmpeg (test machine only).
"""
import argparse, io, json, os, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request, wave

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--bin", required=True)
ap.add_argument("--librispeech", required=True, help="folder that holds LibriSpeech/test-clean")
ap.add_argument("--ljspeech-rows", required=True, help="JSON lines with id and text of LJSpeech-1.1 rows")
ap.add_argument("--stt-limit", type=int, default=0, help="0 = every utterance")
ap.add_argument("--tts-limit", type=int, default=100)
ap.add_argument("--out", required=True)
ap.add_argument("--port", type=int, default=18791)
args = ap.parse_args()

ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
for m in ("whisper-tiny", "vits-ljs", "distilbert-nsfw-text"):
    if not os.path.isdir(os.path.join(ROOT, m)):
        print(json.dumps({"skipped": f"missing model {m}"}))
        sys.exit(0)
TOKEN = "test-token-qa04"
models = tempfile.mkdtemp(prefix="qa04_models_")
os.makedirs(os.path.join(models, "safety"))
for m in ("whisper-tiny", "vits-ljs", "distilbert-nsfw-text"):
    # Symlinks keep the 4 vCPU box's disk free; the runtime reads them in place. The text safety classifier lives
    # under `safety/`, where the content gate looks for it (the transcripts and the TTS text pass the model layer).
    dst = os.path.join(models, "safety", m) if m == "distilbert-nsfw-text" else os.path.join(models, m)
    try:
        shutil.copytree(os.path.join(ROOT, m), dst, copy_function=os.link)
    except OSError:
        shutil.copytree(os.path.join(ROOT, m), dst)


def multipart(wav_bytes, fields):
    b = "----nexusqa04"
    out = io.BytesIO()
    for k, v in fields.items():
        out.write(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    out.write(f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="a.wav"\r\nContent-Type: audio/wav\r\n\r\n'.encode())
    out.write(wav_bytes)
    out.write(f"\r\n--{b}--\r\n".encode())
    return out.getvalue(), f"multipart/form-data; boundary={b}"


def post(S, path, data, ctype, timeout=600):
    rq = urllib.request.Request(S.base + path, data=data, method="POST", headers={"content-type": ctype})
    try:
        with urllib.request.urlopen(rq, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def transcribe(S, wav):
    data, ctype = multipart(wav, {"model": "whisper-tiny", "response_format": "json", "language": "en"})
    t0 = time.perf_counter()
    s, out = post(S, "/v1/audio/transcriptions", data, ctype)
    dt = time.perf_counter() - t0
    text = json.loads(out).get("text", "") if s == 200 and out[:1] == b"{" else None
    return s, text, dt


def wav_seconds(wav):
    with wave.open(io.BytesIO(wav)) as w:
        return w.getnframes() / w.getframerate()


def score(S, pairs):
    """Scores (reference, hypothesis) pairs with the runtime's scorer in chunks; returns per-pair dicts."""
    out = []
    for i in range(0, len(pairs), 200):
        chunk = [{"reference": r, "hypothesis": h} for r, h in pairs[i:i + 200]]
        s, j = S.call("POST", "/v1/nexus/speech/score", {"pairs": chunk}, timeout=120)
        if s != 200:
            raise RuntimeError(f"score failed {s}: {j}")
        out.extend(j["report"]["pairs"] if "report" in j else j["pairs"])
    return out


def corpus(scored):
    words = sum(p["reference_words"] for p in scored)
    edits = sum(p["substitutions"] + p["insertions"] + p["deletions"] for p in scored)
    # CER per pair is a ratio; weight it by the reference length in words as the closest corpus figure we can
    # rebuild from the scorer's answer (stated in the settings string).
    cer_w = sum(p["cer"] * p["reference_words"] for p in scored) / max(words, 1)
    return edits / max(words, 1), cer_w, words


def librispeech_items(folder, limit):
    base = os.path.join(folder, "LibriSpeech", "test-clean")
    items = []
    for spk in sorted(os.listdir(base)):
        for ch in sorted(os.listdir(os.path.join(base, spk))):
            d = os.path.join(base, spk, ch)
            trans = os.path.join(d, f"{spk}-{ch}.trans.txt")
            with open(trans, encoding="utf-8") as f:
                for line in f:
                    uid, text = line.strip().split(" ", 1)
                    items.append((uid, os.path.join(d, uid + ".flac"), text))
    return items[:limit] if limit else items


def flac_to_wav(path, tmp):
    out = os.path.join(tmp, "clip.wav")
    # SECURITY: fixed argument list, no shell (CWE-78); input is a dataset file this script found by name.
    subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-i", path, "-ac", "1", "-ar", "16000",
                    "-sample_fmt", "s16", out], check=True)
    with open(out, "rb") as f:
        return f.read()


hardware = ""
try:
    with open("/proc/cpuinfo") as f:
        cpu = next((l.split(":", 1)[1].strip() for l in f if l.startswith("model name")), "unknown cpu")
    hardware = f"cloud container: {cpu}, {os.cpu_count()} vCPU, CPU only"
except OSError:
    hardware = "unknown"
results = {"hardware": hardware, "stt": [], "tts": []}
today = time.strftime("%Y-%m-%d", time.gmtime())

with H.Server(args.bin, args.port, token=TOKEN, models_dir=models) as S:
    s, proto = S.call("GET", "/v1/nexus/speech/protocol")
    sets = [x.get("id") for x in proto.get("sample_sets", [])] if isinstance(proto, dict) else []
    H.check("QA04-001", "librispeech-test-clean" in sets and "ljspeech-1.1" in sets, {"sets": sets})

    # ---- speech to text on LibriSpeech test-clean -------------------------------------------------------------------
    items = librispeech_items(args.librispeech, args.stt_limit)
    tmp = tempfile.mkdtemp(prefix="qa04_wav_")
    pairs, audio_s, proc_s, failures = [], 0.0, 0.0, 0
    t_start = time.time()
    for n, (uid, path, ref) in enumerate(items):
        wav = flac_to_wav(path, tmp)
        st, hyp, dt = transcribe(S, wav)
        if hyp is None:
            failures += 1
            hyp = ""
        sec = wav_seconds(wav)
        audio_s += sec
        proc_s += dt
        pairs.append((ref, hyp))
        results["stt"].append({"id": uid, "seconds": round(sec, 3), "processing_s": round(dt, 3), "status": st, "hypothesis": hyp})
        if n % 100 == 0:
            print(json.dumps({"progress": n, "of": len(items), "elapsed_s": round(time.time() - t_start)}), flush=True)
    shutil.rmtree(tmp, ignore_errors=True)
    scored = score(S, pairs)
    for r, p in zip(results["stt"], scored):
        r["wer"] = p["wer"]
    wer, cer, words = corpus(scored)
    rtf = proc_s / max(audio_s, 1e-9)
    results["stt_summary"] = {"utterances": len(items), "reference_words": words, "corpus_wer": wer, "corpus_cer_word_weighted": cer,
                              "audio_seconds": audio_s, "processing_seconds": proc_s, "rtf": rtf, "failed_requests": failures}
    H.check("QA04-010", failures == 0, {"failed_requests": failures, "utterances": len(items)})
    # whisper-tiny's published LibriSpeech test-clean WER is about 7.5 % with Whisper's own text normaliser; the
    # runtime's plain normaliser (lowercase, alphanumeric words) counts numbers and spelling variants as errors, so
    # the bound here is a sanity bound, not the published figure.
    H.check("QA04-011", 0.0 < wer < 0.20, results["stt_summary"])
    stt_settings = (f"nexus-runtime candle Whisper, model whisper-tiny (openai/whisper-tiny@169d4a4341), language en, greedy, "
                    f"16 kHz mono WAV via ffmpeg from the FLAC, {len(items)} utterances, corpus WER = total edits / total "
                    f"reference words after lowercase alphanumeric word normalisation (no Whisper text normaliser), "
                    f"CER weighted by reference words; RTF {rtf:.3f}")
    for metric, value in (("WER", wer), ("CER", cer)):
        s, j = S.call("POST", "/v1/nexus/speech/reports", {"sample_set": "librispeech-test-clean", "metric": metric, "value": value,
                                                            "hardware": hardware, "settings": stt_settings[:1000], "run_date": today})
        H.check(f"QA04-02{0 if metric == 'WER' else 1}", s in (200, 201), {"status": s, "answer": j})

    # ---- text to speech on LJSpeech-1.1 transcripts -----------------------------------------------------------------
    rows = [json.loads(l) for l in open(args.ljspeech_rows, encoding="utf-8") if l.strip()][: args.tts_limit]
    synth_s, clip_s, ttfas, rt_pairs = 0.0, 0.0, [], []
    for row in rows:
        body = json.dumps({"model": "vits", "input": row["text"], "voice": "default", "response_format": "wav"}).encode()
        t0 = time.perf_counter()
        st, wav = post(S, "/v1/audio/speech", body, "application/json")
        dt = time.perf_counter() - t0
        if st != 200 or wav[:4] != b"RIFF":
            results["tts"].append({"id": row["id"], "status": st})
            continue
        sec = wav_seconds(wav)
        synth_s += dt
        clip_s += sec
        # Time to first audio on the streaming route: first NDJSON line that carries audio.
        rq = urllib.request.Request(S.base + "/v1/nexus/speech/generate/stream", method="POST",
                                    data=json.dumps({"input": row["text"], "engine": "vits"}).encode(),
                                    headers={"content-type": "application/json"})
        ttfa = None
        t1 = time.perf_counter()
        try:
            with urllib.request.urlopen(rq, timeout=300) as r:
                for line in r:
                    ev = json.loads(line)
                    if ev.get("type") == "chunk":
                        ttfa = (time.perf_counter() - t1) * 1000.0
                        break
                r.read()
        except urllib.error.HTTPError as e:
            results.setdefault("stream_errors", []).append(e.code)
        if ttfa is not None:
            ttfas.append(ttfa)
        st2, hyp, _ = transcribe(S, wav)
        rt_pairs.append((row["text"], hyp or ""))
        results["tts"].append({"id": row["id"], "status": st, "seconds": round(sec, 3), "synthesis_s": round(dt, 3),
                               "ttfa_ms": None if ttfa is None else round(ttfa, 1), "round_trip": hyp})
    rt_scored = score(S, rt_pairs) if rt_pairs else []
    rt_wer = corpus(rt_scored)[0] if rt_scored else None
    tts_rtf = synth_s / max(clip_s, 1e-9)
    ttfas.sort()
    ttfa_med = ttfas[len(ttfas) // 2] if ttfas else None
    results["tts_summary"] = {"rows": len(rows), "clips": len(rt_pairs), "rtf": tts_rtf, "ttfa_median_ms": ttfa_med,
                              "round_trip_corpus_wer": rt_wer, "audio_seconds": clip_s, "synthesis_seconds": synth_s}
    H.check("QA04-030", len(rt_pairs) == len(rows), results["tts_summary"])
    H.check("QA04-031", ttfa_med is not None and rt_wer is not None and rt_wer < 0.5, results["tts_summary"])
    tts_settings = (f"nexus-runtime native VITS voice vits-ljs (kakao-enterprise/vits-ljs@3bcb832139) via POST /v1/audio/speech, "
                    f"first {len(rows)} LJSpeech-1.1 transcripts (metadata order); RTF = synthesis wall seconds / clip seconds; "
                    f"TTFA = first audio line of POST /v1/nexus/speech/generate/stream, median ms; round-trip WER through "
                    f"whisper-tiny, corpus edits / words")
    if ttfa_med is not None and rt_wer is not None:
        for metric, value in (("RTF", tts_rtf), ("TTFA", ttfa_med), ("WER", rt_wer)):
            s, j = S.call("POST", "/v1/nexus/speech/reports", {"sample_set": "ljspeech-1.1", "metric": metric, "value": value,
                                                                "hardware": hardware, "settings": tts_settings[:1000], "run_date": today})
            H.check(f"QA04-04{['RTF', 'TTFA', 'WER'].index(metric)}", s in (200, 201), {"status": s, "answer": j})
    s, j = S.call("GET", "/v1/nexus/speech/reports")
    results["published_reports"] = j
    n_reports = len(j.get("reports", [])) if isinstance(j, dict) else 0
    H.check("QA04-050", n_reports == 5, {"reports": n_reports})

with open(args.out, "w", encoding="utf-8") as f:
    json.dump(results, f, indent=1)
shutil.rmtree(models, ignore_errors=True)
sys.exit(H.finish("live_speech_measure"))
