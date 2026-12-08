#!/usr/bin/env python3
"""tests/real/production/live_video_frames.py -- a vision model answers about a short video (UNX-RUN-17; TEST TOOLING).

Purpose: prove the `input_video` chat part end to end on a real model: the runtime decodes an animated GIF or a
  Motion-JPEG AVI, samples frames with the `av.rs` policy (fps or frame count), and the model's native vision encoder
  sees them (SmolVLM-256M-Instruct, direct GGUF + mmproj).
How: a throw-away server over a models folder holding the SmolVLM GGUF and its mmproj. Videos are made locally with
  ffmpeg from one photo (a lighthouse, zoomed per frame) and from two solid colours (red for 2 s, then blue for 2 s).
  Checks: the lighthouse clip (GIF and AVI) is described with "lighthouse"; the colour clip's answer names red and
  blue; the report's sample times/frame indices follow the policy; refusals: mp4, fps+frames together, a text-only
  model, too many parts, an unknown format label.
Inputs: --bin, --models-dir, --vlm (model name), --text-model (a text-only model in the same folder, optional),
  --media (folder with lighthouse.gif, lighthouse.avi, redblue.gif, lighthouse.mp4).
Trust boundary: loopback only (NIST SC-7). Dependencies: Python standard library.
"""
import argparse, base64, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--bin", required=True)
ap.add_argument("--models-dir", required=True)
ap.add_argument("--vlm", required=True)
ap.add_argument("--text-model")
ap.add_argument("--media", required=True)
ap.add_argument("--port", type=int, default=18823)
args = ap.parse_args()


def b64(name):
    with open(os.path.join(args.media, name), "rb") as f:
        return base64.b64encode(f.read()).decode()


def chat(S, model, question, video=None, fmt="gif", fps=None, frames=None, extra_parts=()):
    parts = [{"type": "text", "text": question}]
    if video is not None:
        v = {"data": video, "format": fmt}
        if fps is not None:
            v["fps"] = fps
        if frames is not None:
            v["frames"] = frames
        parts.append({"type": "input_video", "input_video": v})
    parts.extend(extra_parts)
    return S.call("POST", "/v1/chat/completions", {
        "model": model, "messages": [{"role": "user", "content": parts}],
        "temperature": 0, "max_tokens": 48}, timeout=1200)


def text_of(j):
    return ((j.get("choices") or [{}])[0].get("message") or {}).get("content") or ""


with H.Server(args.bin, args.port, models_dir=args.models_dir) as S:
    st, j = chat(S, args.vlm, "What is shown in this video? Answer in one sentence.", b64("lighthouse.gif"), frames=4)
    vj = j.get("nexus_vision") or j.get("vision") or {}
    H.check("VF-001", st == 200 and "lighthouse" in text_of(j).lower(), {"status": st, "answer": text_of(j), "vision": vj})
    rep = (vj.get("video_parts") or [{}])[0] if isinstance(vj, dict) else {}
    H.check("VF-002", rep.get("format") == "gif" and rep.get("sampled") == 4 and rep.get("source_frames", 0) >= 10,
            rep)
    st, j = chat(S, args.vlm, "What is shown in this video? Answer in one sentence.", b64("lighthouse.avi"), fmt="avi",
                 fps=1.0)
    vj = j.get("nexus_vision") or j.get("vision") or {}
    rep = (vj.get("video_parts") or [{}])[0] if isinstance(vj, dict) else {}
    H.check("VF-003", st == 200 and "lighthouse" in text_of(j).lower() and rep.get("format") == "mjpeg-avi",
            {"status": st, "answer": text_of(j), "report": rep})
    st, j = chat(S, args.vlm, "What colours does this video show, in order?", b64("redblue.gif"), frames=4)
    ans = text_of(j).lower()
    vj = j.get("nexus_vision") or j.get("vision") or {}
    rep = (vj.get("video_parts") or [{}])[0] if isinstance(vj, dict) else {}
    H.check("VF-004", st == 200 and "red" in ans and "blue" in ans, {"answer": text_of(j), "report": rep})
    H.check("VF-005", rep.get("frame_indices") and rep["frame_indices"][0] == 0 and
            rep["frame_indices"][-1] == rep.get("source_frames", 0) - 1, rep)
    # Refusals.
    st, j = chat(S, args.vlm, "What is this?", b64("lighthouse.mp4"), fmt="gif")
    H.check("VF-010", st == 400 and "mp4" in json.dumps(j), {"status": st, "body": j})
    st, j = chat(S, args.vlm, "What is this?", b64("lighthouse.gif"), fps=1.0, frames=4)
    H.check("VF-011", st == 400 and "sampling-ambiguous" in json.dumps(j), {"status": st, "body": j})
    st, j = chat(S, args.vlm, "What is this?", b64("lighthouse.gif"), fmt="mov")
    H.check("VF-012", st == 400, {"status": st, "body": j})
    many = [{"type": "input_video", "input_video": {"data": b64("redblue.gif")}}] * 2
    st, j = chat(S, args.vlm, "What is this?", b64("redblue.gif"), extra_parts=many)
    H.check("VF-013", st == 400 and "at most 2 video parts" in json.dumps(j), {"status": st, "body": j})
    st, j = chat(S, args.vlm, "What is this?", base64.b64encode(b"GIF89a" + b"\x00" * 20).decode())
    H.check("VF-014", st == 400, {"status": st, "body": j})
    if args.text_model:
        st, j = chat(S, args.text_model, "What is this?", b64("redblue.gif"))
        H.check("VF-015", st == 400 and "cannot watch video" in json.dumps(j), {"status": st, "body": j})
H.finish("live_video_frames")
