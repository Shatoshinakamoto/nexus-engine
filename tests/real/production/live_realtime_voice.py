#!/usr/bin/env python3
"""tests/real/production/live_realtime_voice.py -- the realtime voice channel end to end (UNX-RUN-11; TEST TOOLING).

Purpose: prove that `GET /v1/nexus/realtime/ws` carries speech both ways with native models: the caller's audio is
  cut into turns by the server's own voice-activity detector, written down by Whisper, answered by the chat model and
  spoken back by the native voice while the model is still writing; a caller who speaks over the answer cancels it
  (barge-in) and the queued audio is flushed within the 50 ms budget; every delay is measured on the wall clock.
How: a throw-away server over a models folder with a chat model, whisper-tiny, vits-ljs and the safety classifiers.
  Question clips: the runtime's own voice (`/v1/audio/speech`) and real human speech (LibriSpeech test-clean),
  re-sampled to 16 kHz mono PCM16 by ffmpeg (fixed list arguments). A small standard-library WebSocket client (RFC
  6455, masked client frames) streams them in 100 ms chunks. The spoken answer is sent back through
  `/v1/audio/transcriptions` and compared with the answer text (speech both ways).
Inputs: --bin, --models-dir, --model (chat model name), --librispeech (folder holding LibriSpeech/test-clean).
Outputs: JSON lines (checks), a summary line; --out JSON with the measured delays.
Trust boundary: loopback only (NIST SC-7). Dependencies: Python standard library, ffmpeg (test machine only).
"""
import argparse, base64, json, os, socket, struct, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--bin", required=True)
ap.add_argument("--models-dir", required=True)
ap.add_argument("--model", default="qwen-0.5b")
ap.add_argument("--librispeech", required=True)
ap.add_argument("--port", type=int, default=18851)
ap.add_argument("--out")
args = ap.parse_args()
TOKEN = "rt-test-" + os.urandom(8).hex()


class WS:
    """Minimal RFC 6455 client: text frames only, client frames masked, no extensions."""

    def __init__(self, port, path, token=TOKEN, timeout=600):
        self.s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        hdr = (f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n")
        if token:
            hdr += f"Authorization: Bearer {token}\r\n"
        self.s.sendall((hdr + "\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            c = self.s.recv(4096)
            if not c:
                break
            buf += c
        head, _, self.rest = buf.partition(b"\r\n\r\n")
        self.status = int(head.split(b" ")[1]) if head else 0
        self.body = self.rest if self.status != 101 else b""

    def send(self, obj):
        data = json.dumps(obj).encode()
        mask = os.urandom(4)
        n = len(data)
        h = bytes([0x81])
        h += bytes([0x80 | n]) if n < 126 else (bytes([0x80 | 126]) + struct.pack(">H", n) if n < 65536
                                                  else bytes([0x80 | 127]) + struct.pack(">Q", n))
        self.s.sendall(h + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def _read(self, n):
        while len(self.rest) < n:
            c = self.s.recv(65536)
            if not c:
                raise EOFError
            self.rest += c
        out, self.rest = self.rest[:n], self.rest[n:]
        return out

    def recv(self, timeout=None):
        """Next text event as a dict, or None on timeout / close."""
        self.s.settimeout(timeout)
        try:
            b0, b1 = self._read(2)
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            data = self._read(n)
        except (socket.timeout, EOFError, OSError):
            return None
        op = b0 & 0x0F
        if op == 8:
            return None
        if op != 1:
            return self.recv(timeout)
        return json.loads(data)

    def close(self):
        try:
            self.s.sendall(bytes([0x88, 0x80]) + os.urandom(4))
            self.s.close()
        except OSError:
            pass


def pcm16k(path):
    """Any audio file -> 16 kHz mono PCM16 bytes (ffmpeg, list arguments, no shell: CWE-78)."""
    return subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-i", path, "-f", "s16le", "-ac", "1",
                           "-ar", "16000", "-"], check=True, capture_output=True).stdout


def silence(ms):
    return b"\x00\x00" * (16 * ms)


def stream(ws, pcm, chunk_ms=100):
    step = 32 * chunk_ms
    for i in range(0, len(pcm), step):
        ws.send({"type": "input_audio_buffer.append", "audio": base64.b64encode(pcm[i:i + step]).decode()})


def collect(ws, until, timeout=900, on_event=None):
    """Read events until `until(ev)` is true; returns (events, receive times)."""
    evs, ts, end = [], [], time.time() + timeout
    while time.time() < end:
        ev = ws.recv(timeout=max(1, end - time.time()))
        if ev is None:
            break
        evs.append(ev)
        ts.append(time.time())
        if on_event:
            on_event(ev)
        if until(ev):
            break
    return evs, ts


def kinds(evs):
    return [e.get("type") for e in evs]


def audio_of(evs, rid):
    return b"".join(base64.b64decode(e["delta"]) for e in evs if e.get("type") == "response.audio.delta"
                    and e.get("response_id") == rid)


def wav(pcm, rate):
    return (b"RIFF" + struct.pack("<I", 36 + len(pcm)) + b"WAVEfmt " + struct.pack("<IHHIIHH", 16, 1, 1, rate, rate * 2, 2, 16)
            + b"data" + struct.pack("<I", len(pcm)) + pcm)


def words(t):
    return [w.strip(".,!?;:'\"").lower() for w in t.split() if w.strip(".,!?;:'\"")]


def done_of(evs, status=None):
    for e in evs:
        if e.get("type") == "response.done" and (status is None or e["response"].get("status") == status):
            return e["response"]
    return None


work = tempfile.mkdtemp(prefix="rt_voice_")
summary = {}
with H.Server(args.bin, args.port, token=TOKEN, models_dir=args.models_dir) as S:
    # Question clips in the runtime's own voice.
    def say(text, name):
        st, _ = 0, None
        import urllib.request
        req = urllib.request.Request(S.base + "/v1/audio/speech", data=json.dumps(
            {"model": "tts-1", "input": text, "voice": "default", "response_format": "wav"}).encode(),
            headers={"content-type": "application/json", "authorization": "Bearer " + TOKEN}, method="POST")
        with urllib.request.urlopen(req, timeout=600) as r:
            p = os.path.join(work, name + ".wav")
            open(p, "wb").write(r.read())
        return pcm16k(p)

    q1 = say("What is the capital of France?", "q1")
    q2 = say("Please tell me a long story about a sailor and the sea.", "q2")
    q4 = say("What colour is the sky on a clear day?", "q4")
    base = os.path.join(args.librispeech, "LibriSpeech", "test-clean", "1089", "134686")
    human = pcm16k(os.path.join(base, "1089-134686-0000.flac"))[: 16000 * 2 * 4]  # first 4 s of a real speaker

    # 1. The channel offer and refusals before the upgrade.
    st, j = S.call("POST", "/v1/nexus/realtime/channel", {})
    H.check("RT-001", st == 200 and j.get("path") == "/v1/nexus/realtime/ws", {"status": st, "body": j})
    w = WS(args.port, f"/v1/nexus/realtime/ws?model={args.model}", token=None)
    H.check("RT-002", w.status == 401, {"status": w.status, "note": "no management token -> refused before upgrade"})
    w = WS(args.port, "/v1/nexus/realtime/ws?model=..%2Fetc")
    H.check("RT-003", w.status == 400, {"status": w.status, "body": w.body[:160].decode("utf-8", "replace")})

    # 2. One spoken turn: VAD -> Whisper -> chat model -> voice.
    ws = WS(args.port, f"/v1/nexus/realtime/ws?model={args.model}")
    created = ws.recv(timeout=30)
    H.check("RT-010", ws.status == 101 and created and created.get("type") == "session.created",
            {"status": ws.status, "event": created})
    # NNS-8 (2026-12-12): with NEXUS_REALTIME_THALAMUS=1 in the environment the socket reports its mux session.
    want_mux = os.environ.get("NEXUS_REALTIME_THALAMUS") == "1"
    H.check("RT-010b", bool((created or {}).get("session", {}).get("thalamus")) == want_mux,
            {"thalamus": (created or {}).get("session", {}).get("thalamus"), "expected": want_mux})
    t_send = time.time()
    stream(ws, silence(400) + q1 + silence(900))
    evs, ts = collect(ws, lambda e: e.get("type") == "response.done")
    k = kinds(evs)
    tr = next((e for e in evs if e.get("type") == "conversation.item.input_audio_transcription.completed"), {})
    d1 = done_of(evs) or {}
    H.check("RT-011", k[:3] == ["input_audio_buffer.speech_started", "input_audio_buffer.speech_stopped",
                                "input_audio_buffer.committed"], {"first_events": k[:4]})
    H.check("RT-012", "capital" in tr.get("transcript", "").lower() and "france" in tr.get("transcript", "").lower(),
            {"transcript": tr.get("transcript"), "asr_ms": tr.get("nexus_asr_ms")})
    i_first_audio = next((i for i, e in enumerate(evs) if e.get("type") == "response.audio.delta"), None)
    i_done = len(evs) - 1
    H.check("RT-013", d1.get("status") == "completed" and "paris" in d1.get("output_text", "").lower()
            and i_first_audio is not None and i_first_audio < i_done,
            {"answer": d1.get("output_text"), "delays": d1.get("nexus_delays"), "output": d1.get("nexus_output")})
    # Audio started before the model finished writing: the first audio delta precedes the last text delta.
    text_idx = [i for i, e in enumerate(evs) if e.get("type") == "response.audio_transcript.delta"]
    H.check("RT-014", d1.get("nexus_delays", {}).get("first_audio_latency_ms") is not None
            and (len(text_idx) < 2 or i_first_audio < text_idx[-1]),
            {"text_deltas": len(text_idx), "first_audio_event": i_first_audio, "last_text_event": text_idx[-1:] or None,
             "first_audio_latency_ms": d1.get("nexus_delays", {}).get("first_audio_latency_ms")})
    # Speech both ways: the spoken answer, written down again, says the answer text.
    rate = next((e.get("sample_rate") for e in evs if e.get("type") == "response.audio.delta"), 22050)
    out_pcm = audio_of(evs, d1.get("id"))
    st, back = S.call("POST", "/v1/audio/transcriptions", raw=wav(out_pcm, rate), headers={"content-type": "audio/wav"},
                      timeout=600)
    a, b = set(words(back.get("text", ""))), set(words(d1.get("output_text", "")))
    overlap = len(a & b) / max(1, len(b))
    H.check("RT-015", st == 200 and overlap >= 0.6 and d1.get("nexus_output", {}).get("provenance") == "marked",
            {"spoken_back": back.get("text"), "word_overlap": round(overlap, 3), "audio_s": round(len(out_pcm) / 2 / rate, 2),
             "provenance": d1.get("nexus_output", {}).get("provenance")})
    summary["turn1"] = {"delays": d1.get("nexus_delays"), "asr_ms": tr.get("nexus_asr_ms"), "answer": d1.get("output_text"),
                        "client_wall_s": round(ts[-1] - t_send, 2)}

    # 3. Barge-in: a long answer, interrupted by real human speech as soon as its first audio arrives.
    ws.send({"type": "session.update", "session": {"max_response_output_tokens": 200}})
    upd = ws.recv(timeout=30)
    stream(ws, q2 + silence(900))
    evs2, _ = collect(ws, lambda e: e.get("type") == "response.audio.delta")
    rid2 = next((e.get("response_id") for e in evs2 if e.get("type") == "response.audio.delta"), None)
    stream(ws, silence(200) + human + silence(900))
    evs3, _ = collect(ws, lambda e: e.get("type") == "response.done" and e["response"].get("status") == "completed")
    cancelled = done_of(evs3, "cancelled") or {}
    i_cancel = next((i for i, e in enumerate(evs3) if e.get("type") == "response.done"
                     and e["response"].get("status") == "cancelled"), None)
    late_audio = [i for i, e in enumerate(evs3) if e.get("type") == "response.audio.delta" and e.get("response_id") == rid2
                  and i_cancel is not None and i > i_cancel]
    stopped = next((e for e in evs3 if e.get("type") == "nexus.response.stopped"), {})
    d3 = done_of(evs3, "completed") or {}
    H.check("RT-020", upd and upd.get("type") == "session.updated" and rid2 is not None and cancelled.get("id") == rid2
            and cancelled.get("status_details", {}).get("reason") == "turn_detected",
            {"cancelled": cancelled, "interrupted": rid2})
    H.check("RT-021", cancelled.get("nexus_flush_within_budget") is True and not late_audio,
            {"flush_ms": cancelled.get("nexus_flush_ms"), "audio_after_cancel": len(late_audio),
             "engine_stop_ms": stopped.get("engine_stop_ms")})
    H.check("RT-022", d3.get("status") == "completed" and d3.get("nexus_delays", {}).get("roundtrip_ms") is not None,
            {"answer": d3.get("output_text"), "delays": d3.get("nexus_delays"),
             "heard": next((e.get("transcript") for e in evs3 if e.get("type") ==
                            "conversation.item.input_audio_transcription.completed"), None)})
    summary["barge_in"] = {"flush_ms": cancelled.get("nexus_flush_ms"), "engine_stop_ms": stopped.get("engine_stop_ms"),
                           "next_answer_delays": d3.get("nexus_delays")}

    # 4. Manual turns (no server VAD) and a client cancel.
    ws.send({"type": "session.update", "session": {"turn_detection": None, "max_response_output_tokens": 200}})
    upd = ws.recv(timeout=30)
    stream(ws, q2)
    ws.send({"type": "input_audio_buffer.commit"})
    evs4, _ = collect(ws, lambda e: e.get("type") == "response.audio.delta")
    ws.send({"type": "response.cancel"})
    evs5, _ = collect(ws, lambda e: e.get("type") == "nexus.response.stopped", timeout=300)
    c5 = done_of(evs5, "cancelled") or {}
    H.check("RT-030", upd.get("session", {}).get("turn_detection") is None
            and "input_audio_buffer.speech_started" not in kinds(evs4)
            and c5.get("status_details", {}).get("reason") == "client_cancelled" and c5.get("nexus_flush_within_budget"),
            {"cancel": c5, "events_before": kinds(evs4)[:5]})

    # 5. create_response=false: the turn waits for response.create.
    ws.send({"type": "session.update", "session": {"turn_detection": {"type": "server_vad", "create_response": False},
                                                   "max_response_output_tokens": 48}})
    ws.recv(timeout=30)
    stream(ws, silence(300) + q4 + silence(900))
    evs6, _ = collect(ws, lambda e: False, timeout=8)
    no_resp = "response.created" not in kinds(evs6) and "input_audio_buffer.committed" in kinds(evs6)
    ws.send({"type": "response.create"})
    evs7, _ = collect(ws, lambda e: e.get("type") == "response.done")
    d7 = done_of(evs7) or {}
    H.check("RT-031", no_resp and d7.get("status") == "completed" and "blue" in d7.get("output_text", "").lower(),
            {"waited": kinds(evs6), "answer": d7.get("output_text")})

    # 6. The session's delay record.
    ws.send({"type": "nexus.delays.get"})
    dl = ws.recv(timeout=30) or {}
    rec = dl.get("delays", {})
    H.check("RT-040", dl.get("type") == "nexus.delays" and rec.get("barge_ins") == 1 and len(rec.get("flush_ms", [])) >= 2
            and all(f <= 50 for f in rec["flush_ms"]) and rec.get("first_audio_latency_ms") is not None,
            {"delays": rec, "dropped_audio_frames": dl.get("dropped_audio_frames")})
    summary["session_delays"] = dl

    # 7. Hostile and wrong input: named errors, the channel stays open.
    ws.send({"type": "nope"})
    e1 = ws.recv(timeout=10) or {}
    ws.send({"type": "input_audio_buffer.append", "audio": "!!notbase64"})
    e2 = ws.recv(timeout=10) or {}
    ws.send({"type": "input_audio_buffer.append", "audio": base64.b64encode(b"\x00").decode()})
    e3 = ws.recv(timeout=10) or {}
    ws.send({"type": "session.update", "session": {"turn_detection": {"type": "server_vad", "silence_duration_ms": 1}}})
    e4 = ws.recv(timeout=10) or {}
    ws.send({"type": "session.update", "session": {"voice": "alloy"}})
    e5 = ws.recv(timeout=10) or {}
    ws.send({"type": "response.cancel"})
    e6 = ws.recv(timeout=10) or {}
    H.check("RT-050", [e.get("error", {}).get("code") for e in (e1, e2, e3, e4, e5, e6)]
            == ["event-unknown", "audio-invalid", "audio-invalid", "session-invalid", "session-invalid", "no-active-response"]
            and "silence-duration" in e4.get("error", {}).get("message", ""),
            {"errors": [e.get("error") for e in (e1, e2, e3, e4, e5, e6)]})
    ws.close()

    # 8. Channel cap: 8 open channels, the ninth is refused before the upgrade.
    socks = [WS(args.port, f"/v1/nexus/realtime/ws?model={args.model}") for _ in range(8)]
    ninth = WS(args.port, f"/v1/nexus/realtime/ws?model={args.model}")
    H.check("RT-060", all(s.status == 101 for s in socks) and ninth.status == 429,
            {"open": [s.status for s in socks], "ninth": ninth.status})
    for s in socks:
        s.close()
    time.sleep(1)
    again = WS(args.port, f"/v1/nexus/realtime/ws?model={args.model}")
    H.check("RT-061", again.status == 101, {"status_after_closing": again.status})
    again.close()

if args.out:
    json.dump(summary, open(args.out, "w"), indent=1, default=str)
H.finish("live_realtime_voice")
