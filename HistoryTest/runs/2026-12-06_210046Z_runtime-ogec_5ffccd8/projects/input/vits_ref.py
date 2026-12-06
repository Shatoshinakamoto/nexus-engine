"""Reference dump for OGEC-6c: runs HF VitsModel (kakao vits-ljs) with all noise
scales 0 (deterministic) and writes token ids, intermediate tensors and the
waveform as little-endian f32 files for the Rust port to compare against.
Usage: python -I vits_ref.py <model_dir> <out_dir> <text>"""
import json, sys, numpy as np, torch
from transformers import VitsModel, VitsTokenizer
mdir, out, text = sys.argv[1], sys.argv[2], sys.argv[3]
tok = VitsTokenizer.from_pretrained(mdir)
m = VitsModel.from_pretrained(mdir).eval()
m.noise_scale = 0.0; m.noise_scale_duration = 0.0
enc = tok(text=text, return_tensors="pt")
ids = enc["input_ids"]
caps = {}
def hook(name):
    def f(mod, inp, outp):
        caps[name] = outp
    return f
m.text_encoder.register_forward_hook(hook("te"))
m.duration_predictor.register_forward_hook(hook("dur"))
m.flow.register_forward_hook(hook("flow"))
with torch.no_grad():
    o = m(ids)
def w(name, t):
    np.ascontiguousarray(t.detach().float().numpy()).astype("<f4").tofile(f"{out}/{name}.f32")
w("hidden", caps["te"].last_hidden_state); w("means", caps["te"].prior_means); w("logvar", caps["te"].prior_log_variances)
w("logdur", caps["dur"]); w("latents", caps["flow"]); w("wave", o.waveform)
json.dump({"ids": ids[0].tolist(), "phonemes": tok.decode(ids[0]) if False else None,
           "wave_len": o.waveform.shape[-1], "spec_len": int(caps["flow"].shape[-1])}, open(f"{out}/meta.json","w"))
print(ids.shape, o.waveform.shape, caps["flow"].shape)
