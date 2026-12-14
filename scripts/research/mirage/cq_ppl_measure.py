# =============================================================================
# File: scripts/research/mirage/cq_ppl_measure.py
# Purpose: MRG-R1 measurement. Does Cactus's CQ scheme (Hadamard-128 groups, FP16 norm, Lloyd-Max levels) beat
#          NEXUS's Q2A cold-expert copy (32-weight affine 2-bit, f16 scale+min, 3.0 bpw; neuro_elastic.rs) on a real
#          language model? Fake-quantises every MLP matrix (gate/up/down - the "expert" shape) of a small dense model
#          and reports perplexity on a fixed text. Research tool; not shipped.
# Usage:   MIRAGE_DIR=<dir with mirage.cact> /path/venv/bin/python -I cq_ppl_measure.py MODEL_DIR TEXT_FILE [MAX_TOKENS]
#          [CONDITIONS]   (comma list; q4_0+X = Q4_0 first, then X, as for NEXUS cold copies of Q4_0 experts)
# Inputs:  a local Hugging Face model folder (safetensors), a local UTF-8 text file, the CQ codebook from mirage.cact.
# Outputs: one JSON object on stdout {condition: {ppl, bpw}}.
# Security: local files only (no network, trust_remote_code off); weights loaded with safetensors (no pickle, CWE-502).
# Dependencies: torch (CPU), transformers, numpy - scratch venv only.
# =============================================================================
import json, os, sys, time
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cact
from cq_vs_q2a import q2a  # noqa: E402  (prints its own Mirage table on import; harmless)
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

model_dir, text_file = sys.argv[1], sys.argv[2]
max_tokens = int(sys.argv[3]) if len(sys.argv) > 3 else 4096
_, _, cb, _ = cact.read(os.path.join(os.environ.get('MIRAGE_DIR', 'mirage'), 'mirage.cact'))
tok = AutoTokenizer.from_pretrained(model_dir, trust_remote_code=False)
text = open(text_file, encoding='utf-8').read()
ids = tok(text, return_tensors='pt').input_ids[:, :max_tokens]

def ppl(model, win=1024):
    nll, n = 0.0, 0
    with torch.no_grad():
        for s in range(0, ids.shape[1] - 1, win):
            x = ids[:, s:s + win + 1]
            if x.shape[1] < 2:
                break
            out = model(x[:, :-1])
            lp = torch.log_softmax(out.logits.float(), -1)
            nll -= lp.gather(-1, x[:, 1:, None]).sum().item()
            n += x.shape[1] - 1
    return float(np.exp(nll / n))

def q4_0(a):
    """GGML Q4_0 round trip (32-weight blocks, d = signed max / -8, codes round(x/d)+8 in 0..15)."""
    x = a.reshape(-1, 32)
    mx = x[np.arange(len(x)), np.abs(x).argmax(1)][:, None]
    d = (mx / -8.0).astype(np.float16).astype(np.float32)
    idd = np.where(d != 0, 1 / np.where(d != 0, d, 1), 0)
    q = np.clip(np.floor(x * idd + 8.5), 0, 15)
    return ((q - 8) * d).reshape(a.shape)

def fake(w, how):
    a = w.detach().float().numpy()
    if how.startswith('q4_0'):
        a = q4_0(a)
        how = how[5:] or 'none'
    if how == 'none':
        q = a
    elif how == 'q2a':
        q = q2a(a.reshape(-1)).reshape(a.shape)
    else:
        q = cact.quant_cq(a, {'cq2': 2, 'cq3': 3, 'cq4': 4}[how], cb)
    return torch.from_numpy(q.astype(np.float32))

bpw = {'float': 16.0, 'q2a': 3.0, 'cq2': 2.125, 'cq3': 3.125, 'cq4': 4.125,
       'q4_0': 4.5, 'q4_0+q2a': 3.0, 'q4_0+cq3': 3.125, 'q4_0+cq2': 2.125}
conds = sys.argv[4].split(',') if len(sys.argv) > 4 else ['float', 'q2a', 'cq2', 'cq3', 'cq4']
res = {}
for how in conds:
    t = time.time()
    m = AutoModelForCausalLM.from_pretrained(model_dir, torch_dtype=torch.float32, trust_remote_code=False)
    if how != 'float':
        for name, mod in m.named_modules():
            if name.endswith(('mlp.gate_proj', 'mlp.up_proj', 'mlp.down_proj')):
                mod.weight.data = fake(mod.weight, how)
    res[how] = {'ppl': round(ppl(m), 3), 'bpw_mlp': bpw[how], 'seconds': round(time.time() - t, 1)}
    print(how, res[how], file=sys.stderr, flush=True)
    del m
print(json.dumps({'model': os.path.basename(model_dir.rstrip('/')), 'tokens': int(ids.shape[1]), 'results': res}))
