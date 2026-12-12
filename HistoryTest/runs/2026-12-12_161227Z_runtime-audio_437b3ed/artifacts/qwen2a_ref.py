"""Float64 reference for the Qwen2-Audio audio tower and prompt (PRC-21): Hugging Face transformers'
Qwen2AudioProcessor (WhisperFeatureExtractor + the processor's default chat template) and Qwen2AudioEncoder +
Qwen2AudioMultiModalProjector with the weights of a llama.cpp mmproj GGUF, masked exactly as Qwen2AudioModel masks a
padded clip. Writes prompt ids and the kept soft tokens as JSON.
Usage: python -I qwen2a_ref.py <gguf-py dir> <mmproj.gguf> <hf tokenizer dir> <clip.wav> <out.json>. Local files only."""
import json, sys, wave
sys.path.insert(0, sys.argv[1])
import numpy as np, torch
from gguf import GGUFReader
from transformers import AutoTokenizer, WhisperFeatureExtractor
from transformers.models.qwen2_audio.processing_qwen2_audio import Qwen2AudioProcessor
from transformers.models.qwen2_audio.configuration_qwen2_audio import Qwen2AudioEncoderConfig
from transformers.models.qwen2_audio.modeling_qwen2_audio import Qwen2AudioEncoder

mm_path, tok_dir, wav, out = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
with wave.open(wav) as w:
    assert w.getframerate() == 16000 and w.getnchannels() == 1 and w.getsampwidth() == 2
    pcm = np.frombuffer(w.readframes(w.getnframes()), dtype="<i2").astype(np.float32) / 32768.0

proc = Qwen2AudioProcessor(feature_extractor=WhisperFeatureExtractor.from_pretrained(tok_dir),
                           tokenizer=[REDACTED:secret]
conv = [{"role": "user", "content": [{"type": "audio", "audio_url": "clip.wav"},
                                     {"type": "text", "text": "What does the speaker say?"}]}]
text = proc.apply_chat_template(conv, add_generation_prompt=True, tokenize=False)
inp = proc(text=text, audio=[pcm], sampling_rate=16000, return_tensors="pt", padding=True)
ids = inp["input_ids"][0].tolist()
feats = inp["input_features"].double()
flen = int(inp["feature_attention_mask"].sum(-1)[0])

r = GGUFReader(mm_path)
def scalar(k):
    f = r.fields[k]; return f.parts[f.data[0]].tolist()[0]
T = {t.name: t for t in r.tensors}
def arr(name):
    t = T[name]
    return np.array(t.data, dtype=np.float64).reshape([int(x) for x in reversed(t.shape)])
h = int(scalar("clip.audio.embedding_length")); L = int(scalar("clip.audio.block_count"))
heads = int(scalar("clip.audio.attention.head_count")); ff = int(scalar("clip.audio.feed_forward_length"))
m = int(scalar("clip.audio.num_mel_bins"))
cfg = Qwen2AudioEncoderConfig(num_mel_bins=m, encoder_layers=L, encoder_attention_heads=heads, encoder_ffn_dim=ff,
                              d_model=h, max_source_positions=1500)
cfg._attn_implementation = "eager"
enc = Qwen2AudioEncoder(cfg).double().eval()
sd = {"conv1.weight": arr("a.conv1d.1.weight"), "conv1.bias": arr("a.conv1d.1.bias").reshape(-1),
      "conv2.weight": arr("a.conv1d.2.weight"), "conv2.bias": arr("a.conv1d.2.bias").reshape(-1),
      "embed_positions.weight": arr("a.position_embd.weight"),
      "layer_norm.weight": arr("a.post_ln.weight"), "layer_norm.bias": arr("a.post_ln.bias")}
for i in range(L):
    b = f"a.blk.{i}."; o = f"layers.{i}."
    for g, n in (("attn_q", "q_proj"), ("attn_k", "k_proj"), ("attn_v", "v_proj"), ("attn_out", "out_proj")):
        sd[o + f"self_attn.{n}.weight"] = arr(b + g + ".weight")
        if g != "attn_k":
            sd[o + f"self_attn.{n}.bias"] = arr(b + g + ".bias")
    sd[o + "self_attn_layer_norm.weight"] = arr(b + "ln1.weight"); sd[o + "self_attn_layer_norm.bias"] = arr(b + "ln1.bias")
    sd[o + "final_layer_norm.weight"] = arr(b + "ln2.weight"); sd[o + "final_layer_norm.bias"] = arr(b + "ln2.bias")
    sd[o + "fc1.weight"] = arr(b + "ffn_up.weight"); sd[o + "fc1.bias"] = arr(b + "ffn_up.bias")
    sd[o + "fc2.weight"] = arr(b + "ffn_down.weight"); sd[o + "fc2.bias"] = arr(b + "ffn_down.bias")
missing, unexpected = enc.load_state_dict({k: torch.from_numpy(np.ascontiguousarray(v)) for k, v in sd.items()}, strict=False)
assert not missing and not unexpected, (missing, unexpected)
fc_w = torch.from_numpy(arr("mm.a.fc.weight")); fc_b = torch.from_numpy(arr("mm.a.fc.bias"))

feat_len = (flen - 1) // 2 + 1; n_out = (feat_len - 2) // 2 + 1
mask = torch.zeros(1, 1, 1500, 1500, dtype=torch.float64)
mask[..., feat_len:] = float("-inf")  # keys past the real frames, as Qwen2AudioModel builds it
with torch.no_grad():
    hs = enc(feats, attention_mask=mask).last_hidden_state[0]
    toks = (hs @ fc_w.T + fc_b)[:n_out]
json.dump({"ids": ids, "mel_frames": flen, "n_tokens": n_out, "tokens": toks.tolist(),
           "features": feats[0, :, :8].tolist()}, open(out, "w"))
print("ids", len(ids), "frames", flen, "tokens", n_out, "audio ids", ids.count(proc.audio_token_id))
