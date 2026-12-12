#!/usr/bin/env python3
"""Float64 reference for the Gemma 3n audio tower (PRC-21b).

Builds Hugging Face transformers' own `Gemma3nAudioEncoder` and `Gemma3nMultimodalEmbedder` (modeling_gemma3n.py)
in float64, loads their weights from the model's safetensors (bf16, read with `safe_open`, no pickle), runs the
Hugging Face feature extractor on a 16 kHz mono WAV, and writes what the NEXUS native tower must reproduce:

  mel.f32     log-mel features from Gemma3nAudioFeatureExtractor._extract_spectrogram run in float64
              (frames x 128, stored as little-endian float32); mel_f32pipeline.f32 = the stock float32 pipeline
  tokens.f64  the 189 vectors fed to the text model: 188 audio slots (masked ones and the fixed tail = padding
              embedding of id 262399) then the <end_of_audio> embedding (id 262272), float64 little-endian
  meta.json   shapes, valid-frame counts, the processor's prompt ids for a fixed question, and tokens as JSON rows
              (embeds file for gemma3n_ref.py: {"at": first audio position, "rows": [...]})

Usage: python -I gemma3n_audio_ref.py --hf <checkpoint dir> --wav <clip.wav> --out <dir> [--question TEXT]
Security: weights are read with safetensors (no pickle); the WAV is parsed with the stdlib `wave` module; paths come
from the command line only.
"""
import argparse, json, os, struct, wave

import numpy as np
import torch
from safetensors import safe_open
from transformers import AutoProcessor
from transformers.models.gemma3n import modeling_gemma3n as M
from transformers.models.gemma3n.configuration_gemma3n import Gemma3nAudioConfig, Gemma3nTextConfig

DT = torch.float64


def read_wav(path):
    with wave.open(path, "rb") as w:
        assert w.getnchannels() == 1 and w.getsampwidth() == 2 and w.getframerate() == 16000, "need 16 kHz mono s16"
        raw = w.readframes(w.getnframes())
    return np.frombuffer(raw, dtype="<i2").astype(np.float32) / 32768.0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hf", required=True)
    ap.add_argument("--wav", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--question", default="Transcribe this audio clip exactly.")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    cfg_all = json.load(open(os.path.join(a.hf, "config.json")))
    acfg = Gemma3nAudioConfig(**{k: v for k, v in cfg_all["audio_config"].items() if k not in ("model_type", "torch_dtype")})
    tcfg = Gemma3nTextConfig(**{k: v for k, v in cfg_all["text_config"].items()
                                if k not in ("architectures", "model_type", "torch_dtype", "dtype")})
    idx = json.load(open(os.path.join(a.hf, "model.safetensors.index.json")))["weight_map"]

    def load_prefix(module, prefix):
        want = {k[len(prefix):]: v for k, v in idx.items() if k.startswith(prefix)}
        sd = {}
        for shard in sorted(set(want.values())):
            with safe_open(os.path.join(a.hf, shard), framework="pt") as f:
                for k, v in want.items():
                    if v == shard:
                        sd[k] = f.get_tensor(prefix + k).to(DT)
        missing, unexpected = module.load_state_dict(sd, strict=False)
        assert not unexpected, unexpected
        # Only non-persistent buffers may be missing.
        assert all("inv_timescales" in m or "local_causal" in m or "softcap" in m or "q_scale" in m
                   or "gradient_clipping" in m for m in missing), missing

    enc = M.Gemma3nAudioEncoder(acfg).to(DT).eval()
    load_prefix(enc, "model.audio_tower.")
    emb = M.Gemma3nMultimodalEmbedder(acfg, tcfg).to(DT).eval()
    load_prefix(emb, "model.embed_audio.")

    proc = AutoProcessor.from_pretrained(a.hf)
    pcm = read_wav(a.wav)
    # The extractor runs in the input's precision (NumPy 2 FFTs float32 input in float32); the reference uses a
    # float64 waveform so the features are float64-exact up to the final float32 cast. The float32-pipeline
    # features (what the stock processor gives for a float32 waveform) are written too, for comparison.
    feats32 = proc.feature_extractor([pcm], return_tensors="np")
    feats32["input_features"][0].astype("<f4").tofile(os.path.join(a.out, "mel_f32pipeline.f32"))
    # `pad` casts the waveform to float32, and NumPy 2 then runs the FFT in float32 (about 1e-3 error in the log of
    # low-energy bins). For a float64 reference the extractor's own `_extract_spectrogram` is called directly on the
    # same zero-padded waveform in float64.
    fe = proc.feature_extractor
    n = pcm.shape[0]
    padded = -(-n // 128) * 128
    wav64 = np.zeros(padded, dtype=np.float64)
    wav64[:n] = pcm
    amask = np.zeros(padded, dtype=np.int32)
    amask[:n] = 1
    mel, mask = fe._extract_spectrogram(wav64, amask)  # [frames, 128] float64, frame mask
    assert mask.shape[0] == feats32["input_features_mask"][0].shape[0] and (mask == feats32["input_features_mask"][0]).all()
    mel.astype("<f4").tofile(os.path.join(a.out, "mel.f32"))

    with torch.no_grad():
        x = torch.from_numpy(mel).to(DT).unsqueeze(0)
        m = torch.from_numpy(~mask).unsqueeze(0)  # encoder wants True = padding
        out = enc(x, m, return_dict=True)
        soft = emb(inputs_embeds=out.last_hidden_state)[0]  # [n_tok, 2048]
        amask = out.audio_mel_mask[0]
        pad = emb(input_ids=torch.tensor([[cfg_all["text_config"]["vocab_size"] - 1]]))[0, 0]
        end = emb(input_ids=torch.tensor([[cfg_all["eoa_token_id"]]]))[0, 0]
        rows = [pad if bool(amask[i]) else soft[i] for i in range(soft.shape[0])]
        rows += [pad] * (cfg_all["audio_soft_tokens_per_image"] - len(rows))
        rows.append(end)
        toks = torch.stack(rows)
    toks.numpy().astype("<f8").tofile(os.path.join(a.out, "tokens.f64"))

    msgs = [{"role": "user", "content": [{"type": "audio", "audio": pcm}, {"type": "text", "text": a.question}]}]
    ids = proc.apply_chat_template(msgs, add_generation_prompt=True, tokenize=True, return_dict=True,
                                   return_tensors="np")["input_ids"][0].tolist()
    at = ids.index(cfg_all["boa_token_id"]) + 1
    meta = {
        "mel_frames": int(mel.shape[0]), "mel_valid": int(mask.sum()), "n_tokens": int(toks.shape[0]),
        "encoder_tokens": int(soft.shape[0]), "encoder_valid": int((~amask).sum()),
        "prompt_ids": ids, "audio_at": at, "question": a.question,
        "samples": int(pcm.shape[0]),
    }
    json.dump(meta, open(os.path.join(a.out, "meta.json"), "w"))
    json.dump({"at": at, "rows": toks.tolist()}, open(os.path.join(a.out, "embeds.json"), "w"))
    # ids for gemma3n_ref.py: ids past the GGUF vocabulary (placeholders, <end_of_audio>) become 0 there anyway.
    json.dump([i if i < 262144 else 0 for i in ids], open(os.path.join(a.out, "prompt_ids_gguf.json"), "w"))
    print(json.dumps({k: v for k, v in meta.items() if k != "prompt_ids"}))


if __name__ == "__main__":
    main()
