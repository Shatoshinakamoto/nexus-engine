#!/usr/bin/env python3
"""A/B check for `nexus-fit --auto` (roadmap RTM-16): engine defaults vs the Auto settings.

Runs `nexus-fit --auto --speed 0.9 --memory 0.2 --emit env`, then 3 interleaved `nexus-runtime bench` runs per
arm and model (64 tokens, a counting prompt), and prints median decode tok/s per arm, the speedup and whether
every run produced the same token ids (Auto must never change output).
Security: binaries run with argument lists, no shell (CWE-78), with timeouts (CWE-400); only NEXUS_* names with
values that `auto_plan::env_lines` already allow-listed are put in the child environment; output names models by
base name only (CWE-200). Standard library only.
Usage: python3 -I tests/real/runtime/auto_ab.py <target>/release MODEL.gguf...
"""
import json, os, subprocess, sys, statistics
B = sys.argv[1]; models = sys.argv[2:]
env_auto = {}
for line in subprocess.run([f"{B}/nexus-fit", "--auto", "--speed", "0.9", "--memory", "0.2", "--emit", "env"], capture_output=True, text=True, check=True).stdout.splitlines():
    if line and not line.startswith("#"):
        k, v = line.split("=", 1)
        if k.startswith("NEXUS_") and v.replace("-", "").isalnum():  # SECURITY: allow-list (CWE-20)
            env_auto[k] = v
PROMPT = "List the numbers from 1 to 40 separated by commas: 1, 2, 3, 4, 5,"
res = {}
for m in models:
    name = os.path.basename(m)
    for rep in range(3):
        for arm in ("default", "auto"):
            env = dict(os.environ); env.update(env_auto if arm == "auto" else {})
            out = subprocess.run([f"{B}/nexus-runtime", "bench", "--json", "--tokens", "64", "--prompt", PROMPT, m], capture_output=True, text=True, env=env, check=True, timeout=1800).stdout
            b = json.loads(out)
            dec = (b["generated_tokens"] - 1) / ((b["total_ms"] - b["ttft_ms"]) / 1000) if b["generated_tokens"] > 1 else None
            res.setdefault(name, {}).setdefault(arm, []).append({"decode_tok_s": dec, "ids": b["generated_token_ids"]})
for name, arms in res.items():
    d = statistics.median(x["decode_tok_s"] for x in arms["default"]); a = statistics.median(x["decode_tok_s"] for x in arms["auto"])
    same = all(x["ids"] == arms["default"][0]["ids"] for x in arms["default"] + arms["auto"])
    print(json.dumps({"model": name, "default_tok_s": round(d, 2), "auto_tok_s": round(a, 2), "speedup": round(a / d, 3), "same_tokens": same}))
print(json.dumps({"auto_env": env_auto}))
