#!/usr/bin/env python3
# =============================================================================
# File: crates/nexus-runtime/tests/fixtures/hf_parity/make_fixtures.py
# Purpose: TEST FIXTURE GENERATOR (not shipped). Builds tiny randomly initialised HuggingFace
#          transformers mixers (Mamba-1, Mamba-2, RecurrentGemma RG-LRU) and records their weights
#          (safetensors, HF tensor names) plus an input sequence and HF's own output (JSON), so the
#          Rust contract test for CAP-166 can check the native kernels against the reference
#          implementation without torch at test time.
# Run:     python -I make_fixtures.py   (needs torch==2.5.1+cpu, transformers==4.57.1, safetensors)
# Security: writes only next to this script; seeded, no network, no secrets.
# =============================================================================
import json, os, sys
import torch
from safetensors.torch import save_file
from transformers import MambaConfig, Mamba2Config, RecurrentGemmaConfig
from transformers.models.mamba.modeling_mamba import MambaMixer
from transformers.models.mamba2.modeling_mamba2 import Mamba2Mixer
from transformers.models.recurrent_gemma.modeling_recurrent_gemma import RecurrentGemmaRglru

HERE = os.path.dirname(os.path.abspath(__file__))
torch.manual_seed(1234)
T = 7

def randomise(mod):
    # Default inits leave some tensors constant; give every parameter visible random values.
    with torch.no_grad():
        for n, p in mod.named_parameters():
            p.copy_(torch.randn_like(p) * 0.4)
            if n.endswith("A_log"):
                p.copy_(torch.rand_like(p) * 1.5 - 0.5)
            if "norm" in n:
                p.copy_(1.0 + 0.2 * torch.randn_like(p))

def dump(name, mod, prefix, x, y, extra):
    sd = {prefix + k: v.detach().contiguous().float() for k, v in mod.state_dict().items()}
    save_file(sd, os.path.join(HERE, f"{name}.safetensors"))
    json.dump({"input": x[0].tolist(), "output": y[0].tolist(), **extra}, open(os.path.join(HERE, f"{name}.json"), "w"))

# Mamba-1 mixer
c1 = MambaConfig(hidden_size=8, state_size=4, expand=2, conv_kernel=4, time_step_rank=2, num_hidden_layers=1, use_conv_bias=True, use_bias=False)
m1 = MambaMixer(c1, layer_idx=0).eval(); randomise(m1)
x = torch.randn(1, T, 8)
with torch.no_grad():
    y = m1.slow_forward(x)
dump("mamba1", m1, "backbone.layers.0.mixer.", x, y, {"transformers": "4.57.1", "torch": torch.__version__})

# Mamba-2 mixer (4 heads of 4, one B/C group)
c2 = Mamba2Config(hidden_size=8, state_size=4, expand=2, n_groups=1, head_dim=4, num_heads=4, conv_kernel=4, num_hidden_layers=1, use_conv_bias=True, use_bias=False, layer_norm_epsilon=1e-5, chunk_size=4)
m2 = Mamba2Mixer(c2, layer_idx=0).eval(); randomise(m2)
x = torch.randn(1, T, 8)
with torch.no_grad():
    y = m2.torch_forward(x)
dump("mamba2", m2, "backbone.layers.0.mixer.", x, y, {"n_group": 1, "eps": 1e-5})

# RecurrentGemma RG-LRU (width 8, 2 heads)
c3 = RecurrentGemmaConfig(hidden_size=8, lru_width=8, num_attention_heads=2, num_hidden_layers=1, vocab_size=16, intermediate_size=16)
m3 = RecurrentGemmaRglru(c3).eval(); randomise(m3)
x = torch.randn(1, T, 8)
with torch.no_grad():
    y = m3(x, torch.arange(T)[None, :])
dump("rglru", m3, "model.layers.0.temporal_block.rg_lru.", x, y, {})
print("ok")
