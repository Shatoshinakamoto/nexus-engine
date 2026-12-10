# Video input for vision models (`UNX-RUN-17`)

## Overview

A chat request can carry a short video. The runtime decodes it, takes a few frames at evenly spaced times (the
`av.rs` sampling policy), and gives those frames to a model with a native vision encoder (SmolVLM, Qwen2-VL,
Gemma 3), together with a one-line note that says when each frame was taken. The model can then answer about the
clip. Audio clips already reach models with a native audio encoder (Voxtral, `NRT-8`), so both halves of row
`UNX-RUN-17` now run on real models.

Supported containers: **animated GIF** and **Motion-JPEG AVI**. MP4/MOV (H.264/H.265) and WebM/MKV are refused by
name: decoding those codecs needs a large native decoder that the runtime does not ship.

## How it works

```mermaid
flowchart LR
    A[chat part input_video base64] --> B[flatten: label allow-list, count and size caps]
    B --> C[base64 decode, 48 MiB cap]
    C --> D{magic bytes}
    D -->|GIF87a/GIF89a| E[gif crate: pass 1 delays, pass 2 composite with disposal]
    D -->|RIFF AVI| F[RIFF walk: avih frame time, movi 00dc/00db chunks]
    D -->|ftyp / EBML / other| X[refused by name]
    E --> G[av.rs frame_timestamps: fps or frames, clamp 4..128, budget cap]
    F --> G
    G --> H[frames at sample times, RGB8]
    H --> I[pictures of that chat turn + note with the times]
    I --> J[native vision encoder]
```

- `crate::video_frames::sample_video(bytes, policy, max_frames)` returns `SampledVideo` (format, source frames,
  duration, sample times, source indices, RGB8 frames). The frame shown at time `t` is the last frame that started at
  or before `t`.
- GIF: frames are composited on the canvas (transparent pixels keep the canvas; disposal `Background` clears the
  sub-frame, `Previous` restores the canvas). Delays below 2/100 s count as 1/10 s (browser rule).
- AVI: only the sampled JPEG frames are decoded (pinned `zune-jpeg` through `image_codec`).
- `crate::vision_input::frames_from_video_parts` turns each `input_video` part into frames for its chat turn and
  shares the request's picture budget (`MAX_CHAT_IMAGES` = 8, minus the request's images) evenly between videos.
- The chat answer reports `nexus_vision.video_parts[]` with `format`, `source_frames`, `duration_s`, `sampled`,
  `timestamps_s` and `frame_indices`.

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| Decompression bombs, huge canvases | Caps: 64 MiB base64, 48 MiB bytes, 10,000 source frames, sides up to 4096, 16.7 M pixels, 600 s, per-frame GIF memory limit | CWE-400, CWE-409, NIST SP 800-53 SI-10 |
| Out-of-bounds reads in the RIFF walk | Checked offsets and sizes on every chunk, truncation refused, bounded LIST nesting | CWE-125, CWE-787 |
| Format confusion | Format chosen by magic bytes; the label only passes an allow-list (`gif`, `avi`) | CWE-20 |
| Ambiguous sampling | `fps` and `frames` together are refused (`sampling-ambiguous`), fps range and frame-count bounds from `av.rs` | CWE-20 |
| Text-only models silently ignoring video | Refused: "this model has no vision encoder; it cannot watch video" | CWE-754 |
| Error detail leaks | Fixed refusal strings plus numbers; no client data echoed | CWE-209 |
| Blocking the server | Decoding runs on a blocking worker (`spawn_blocking`) | CWE-400 |

## How to use it

```json
{
  "model": "SmolVLM-256M-Instruct-Q8_0",
  "messages": [{"role": "user", "content": [
    {"type": "text", "text": "What is shown in this video?"},
    {"type": "input_video", "input_video": {"data": "<base64 GIF>", "format": "gif", "frames": 4}}
  ]}],
  "temperature": 0
}
```

| Field | Type | Default | Allowed | Meaning |
|---|---|---|---|---|
| `data` | base64 string | required | at most 64 MiB | the video file |
| `format` | string | `gif` | `gif`, `avi` | label only; the bytes decide |
| `fps` | number | none | `0 < fps <= 8` | sample this many frames per second |
| `frames` | integer | none | `2..=128` (rounded to even) | sample this many frames |

With neither, 2 frames per second (at least 4). The count is then capped by the request's picture budget (8).
At most 2 video parts per request. To make a Motion-JPEG AVI: `ffmpeg -i in.mp4 -t 10 -r 4 -c:v mjpeg -q:v 3 out.avi`.

## Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `gif` | `=0.14.2` (default features off, `std`) | animated GIF decode | OSV.dev query 2026-12-08: no advisories |
| `zune-jpeg` | `=0.5.15` (existing) | Motion-JPEG frames | existing pin |

## Limitations and known risks

- No MP4/MOV/WebM decoding (H.264/H.265/VP9/AV1). Convert first (see above).
- Frames go in as separate pictures; Qwen2-VL's temporal video patches (two frames per patch) are not used.
- A small model may add details that are not in the clip (SmolVLM-256M named a third colour in the test).
- At most 8 pictures per request, so long clips are sampled sparsely.

## Troubleshooting

| Error | Fix |
|---|---|
| `mp4/mov video is not decoded natively` | Convert to GIF or Motion-JPEG AVI. |
| `sampling-ambiguous:fps-and-nframes` | Send `fps` or `frames`, not both. |
| `only Motion-JPEG AVI is decoded natively` | The AVI holds another codec; re-encode with `-c:v mjpeg`. |
| `no room for video frames` | The request already carries 8 pictures. |

## Test evidence

- Unit tests `video_frames::tests` (3): GIF sampling and compositing, RIFF walk bounds and truncation, refusals.
- Live `tests/real/production/live_video_frames.py` 11/11 with SmolVLM-256M-Instruct: the lighthouse GIF and AVI
  are described as a lighthouse; the red-then-blue clip's answer names red and blue (plus a hallucinated green);
  refusals for mp4, fps+frames, an unknown label, too many parts, a broken GIF and a text-only model. HistoryTest run
  listed in `HistoryTest/INDEX.csv` under area `unx-run17-video`.
- Audio half: Voxtral runs `2026-12-02_020722Z_runtime-audio_b02f455` and `2026-12-02_021136Z_runtime-audio_b02f455`.
