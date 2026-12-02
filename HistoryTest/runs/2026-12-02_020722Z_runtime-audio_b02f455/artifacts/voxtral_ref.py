"""Independent float64 NumPy reference for the Voxtral audio tower (NRT-8 test evidence).

Implements the Hugging Face formulas, read as specifications:
  - WhisperFeatureExtractor: zero-pad to whole 30 s windows, centred STFT (reflect pad 200), periodic Hann window,
    power spectrum (numpy rfft), Slaney mel filters (transformers `mel_filter_bank(norm="slaney",
    mel_scale="slaney")`), drop the last frame, log10(max(x, 1e-10)), floor at max - 8, (x + 4) / 4;
  - VoxtralEncoder (Whisper encoder): conv1d(k3, p1) + GELU, conv1d(k3, s2, p1) + GELU, + learned positions,
    pre-LN blocks (q/v/out biases, k without bias, softmax(q k^T / sqrt(d))), GELU MLP, final LayerNorm;
  - VoxtralMultiModalProjector: reshape to (-1, hidden * 4), Linear, GELU, Linear (no biases).
Reads the llama.cpp mmproj GGUF directly (F32, F16 and Q8_0 tensors), the WAV with the standard library.

Usage: PYTHONPATH=<dir with scipy> python3 voxtral_ref.py MMPROJ.gguf CLIP.wav OUT_DIR
Writes OUT_DIR/mel.f32 (n_mels x frames, row-major, little-endian), OUT_DIR/tokens.f32 (tokens x width) and
OUT_DIR/ref.json (shapes, wav name).
"""
import json
import math
import os
import struct
import sys
import wave

import numpy as np

GGML_F32, GGML_F16, GGML_Q8_0 = 0, 1, 8


def read_gguf(path):
    f = open(path, "rb")

    def r(fmt):
        n = struct.calcsize("<" + fmt)
        return struct.unpack("<" + fmt, f.read(n))

    assert f.read(4) == b"GGUF"
    (_ver,) = r("I")
    nt, nkv = r("QQ")

    def rs():
        (n,) = r("Q")
        return f.read(n).decode("utf-8", "replace")

    T = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f", 7: "?", 10: "Q", 11: "q", 12: "d"}

    def rv(t):
        if t == 8:
            return rs()
        if t == 9:
            et, n = r("IQ")
            return [rv(et) for _ in range(n)]
        return r(T[t])[0]

    kv = {}
    for _ in range(nkv):
        k = rs()
        (t,) = r("I")
        kv[k] = rv(t)
    infos = []
    for _ in range(nt):
        name = rs()
        (nd,) = r("I")
        dims = r("Q" * nd)
        (ty,) = r("I")
        (off,) = r("Q")
        infos.append((name, dims, ty, off))
    align = kv.get("general.alignment", 32)
    base = (f.tell() + align - 1) // align * align
    data = np.memmap(path, dtype=np.uint8, mode="r")
    tensors = {}
    for name, dims, ty, off in infos:
        n = int(np.prod(dims))
        start = base + off
        if ty == GGML_F32:
            a = np.frombuffer(data[start : start + 4 * n].tobytes(), dtype="<f4").astype(np.float64)
        elif ty == GGML_F16:
            a = np.frombuffer(data[start : start + 2 * n].tobytes(), dtype="<f2").astype(np.float64)
        elif ty == GGML_Q8_0:
            nb = n // 32
            raw = data[start : start + 34 * nb].tobytes()
            blk = np.frombuffer(raw, dtype=np.dtype([("d", "<f2"), ("q", "i1", (32,))]))
            a = (blk["d"].astype(np.float64)[:, None] * blk["q"].astype(np.float64)).reshape(-1)
        else:
            raise SystemExit(f"unsupported tensor type {ty} for {name}")
        # GGUF dims are fastest-first; row-major shape is the reverse.
        tensors[name] = a.reshape(tuple(reversed(dims)))
    return kv, tensors


def hz_to_mel(f):
    f = np.asarray(f, dtype=np.float64)
    min_log_hz, min_log_mel, logstep = 1000.0, 15.0, 27.0 / np.log(6.4)
    mels = 3.0 * f / 200.0
    return np.where(f >= min_log_hz, min_log_mel + np.log(np.maximum(f, 1e-12) / min_log_hz) * logstep, mels)


def mel_to_hz(m):
    m = np.asarray(m, dtype=np.float64)
    min_log_hz, min_log_mel, logstep = 1000.0, 15.0, np.log(6.4) / 27.0
    freqs = 200.0 * m / 3.0
    return np.where(m >= min_log_mel, min_log_hz * np.exp(logstep * (m - min_log_mel)), freqs)


def mel_filters(n_mels, n_freq=201, sr=16000):
    # transformers.audio_utils.mel_filter_bank(num_frequency_bins=201, num_mel_filters, 0, 8000, 16000,
    # norm="slaney", mel_scale="slaney"); returned here as (n_mels, n_freq).
    fft_freqs = np.linspace(0, sr // 2, n_freq)
    mel_pts = np.linspace(hz_to_mel(0.0), hz_to_mel(8000.0), n_mels + 2)
    filt_freqs = mel_to_hz(mel_pts)
    fdiff = np.diff(filt_freqs)
    slopes = filt_freqs[None, :] - fft_freqs[:, None]
    down = -slopes[:, :-2] / fdiff[:-1]
    up = slopes[:, 2:] / fdiff[1:]
    fb = np.maximum(0, np.minimum(down, up))  # (n_freq, n_mels)
    enorm = 2.0 / (filt_freqs[2 : n_mels + 2] - filt_freqs[:n_mels])
    fb *= enorm[None, :]
    return fb.T


def features(x, n_mels):
    win = 480000
    total = max(1, math.ceil(len(x) / win)) * win
    xp = np.zeros(total)
    xp[: len(x)] = x
    xp = np.pad(xp, 200, mode="reflect")
    n = np.arange(400)
    hann = 0.5 - 0.5 * np.cos(2 * np.pi * n / 400)
    frames = 1 + (len(xp) - 400) // 160
    idx = np.arange(400)[None, :] + 160 * np.arange(frames)[:, None]
    spec = np.abs(np.fft.rfft(xp[idx] * hann, axis=1)) ** 2  # (frames, 201)
    mel = mel_filters(n_mels) @ spec.T  # (n_mels, frames)
    mel = mel[:, :-1]
    logm = np.log10(np.maximum(mel, 1e-10))
    logm = np.maximum(logm, logm.max() - 8.0)
    return (logm + 4.0) / 4.0


def gelu(x):
    # Exact (erf) GELU in float64; scipy.special.erf (scipy 1.18.1, reference tool only, not shipped).
    from scipy.special import erf

    return 0.5 * x * (1.0 + erf(x / np.sqrt(2.0)))


def layer_norm(x, w, b, eps):
    mu = x.mean(-1, keepdims=True)
    var = ((x - mu) ** 2).mean(-1, keepdims=True)
    return (x - mu) / np.sqrt(var + eps) * w + b


def conv1d(x, w, b, stride):
    # x (c_in, L), w (c_out, c_in, 3), padding 1.
    c_in, L = x.shape
    xp = np.pad(x, ((0, 0), (1, 1)))
    out_len = (L + 2 - 3) // stride + 1
    cols = np.stack([xp[:, k : k + stride * out_len : stride][:, :out_len] for k in range(3)], axis=-1)  # (c_in, out, 3)
    return np.einsum("oik,iuk->ou", w, cols) + b.reshape(-1, 1)


def main():
    mmproj, wav_path, out_dir = sys.argv[1:4]
    kv, T = read_gguf(mmproj)
    n_mels = kv["clip.audio.num_mel_bins"]
    heads = kv["clip.audio.attention.head_count"]
    layers = kv["clip.audio.block_count"]
    eps = kv["clip.audio.attention.layer_norm_epsilon"]
    stack = kv["clip.audio.projector.stack_factor"]
    w = wave.open(wav_path)
    assert w.getframerate() == 16000 and w.getnchannels() == 1 and w.getsampwidth() == 2
    pcm = np.frombuffer(w.readframes(w.getnframes()), dtype="<i2").astype(np.float64) / 32768.0
    mel = features(pcm, n_mels)
    os.makedirs(out_dir, exist_ok=True)
    mel.astype("<f4").tofile(os.path.join(out_dir, "mel.f32"))
    print("mel", mel.shape, float(mel.min()), float(mel.max()), flush=True)
    tokens = []
    for wi in range(mel.shape[1] // 3000):
        x = mel[:, wi * 3000 : (wi + 1) * 3000]
        x = gelu(conv1d(x, T["a.conv1d.1.weight"], T["a.conv1d.1.bias"], 1))
        x = gelu(conv1d(x, T["a.conv1d.2.weight"], T["a.conv1d.2.bias"], 2))
        x = x.T + T["a.position_embd.weight"]
        h = x.shape[1]
        hd = h // heads
        for i in range(layers):
            p = lambda s: T[f"a.blk.{i}.{s}"]
            y = layer_norm(x, p("ln1.weight"), p("ln1.bias"), eps)
            q = y @ p("attn_q.weight").T + p("attn_q.bias")
            k = y @ p("attn_k.weight").T
            v = y @ p("attn_v.weight").T + p("attn_v.bias")
            outs = []
            for hh in range(heads):
                sl = slice(hh * hd, (hh + 1) * hd)
                s = q[:, sl] @ k[:, sl].T / np.sqrt(hd)
                s = np.exp(s - s.max(-1, keepdims=True))
                s /= s.sum(-1, keepdims=True)
                outs.append(s @ v[:, sl])
            x = x + np.concatenate(outs, 1) @ p("attn_out.weight").T + p("attn_out.bias")
            y = layer_norm(x, p("ln2.weight"), p("ln2.bias"), eps)
            x = x + gelu(y @ p("ffn_up.weight").T + p("ffn_up.bias")) @ p("ffn_down.weight").T + p("ffn_down.bias")
            print("layer", i, flush=True)
        x = layer_norm(x, T["a.post_ln.weight"], T["a.post_ln.bias"], eps)
        x = x.reshape(-1, h * stack)
        x = gelu(x @ T["mm.a.mlp.1.weight"].T) @ T["mm.a.mlp.2.weight"].T
        tokens.append(x)
    tokens = np.concatenate(tokens, 0)
    tokens.astype("<f4").tofile(os.path.join(out_dir, "tokens.f32"))
    json.dump(
        {"wav": os.path.basename(wav_path), "mel_shape": list(mel.shape), "tokens_shape": list(tokens.shape)},
        open(os.path.join(out_dir, "ref.json"), "w"),
    )
    print("tokens", tokens.shape, float(np.abs(tokens).max()))


if __name__ == "__main__":
    main()
