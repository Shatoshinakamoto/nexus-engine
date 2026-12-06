"""Summarise the LAT A/B JSON files in a folder (argv[1]): one line per run, plus token-id equality checks."""
import json
import pathlib
import sys

d = pathlib.Path(sys.argv[1])


def load(name):
    p = d / f"{name}.json"
    txt = p.read_text(encoding="utf-8").strip() if p.exists() else ""
    if not txt:
        return None
    lines = [json.loads(x) for x in txt.splitlines() if x.strip()]
    return lines if len(lines) > 1 else lines[0]


def full_line(r):
    pf = " / ".join(f"{x['ttft_ms']:.0f}" for x in r["prefill"])
    dec = {x["row"]: x["tok_s"] for x in r["decode"]}
    return f"prefill {pf} ms | short {dec['decode_short']:.1f} long {dec['decode_long']:.1f} sampled {dec['sampled']:.1f} tok/s | tok {r['tokenize']['ms']:.2f} ms"


def ids(r):
    return {x["row"]: x["token_ids"] for x in r["decode"]} if r else None


for n in ["pool-base", "pool-work", "pool-base2", "pool-work2"]:
    r = load(n)
    print(n, [round(x["pool_dispatch_us"], 2) for x in r] if r else "missing")
ref = {}
for m in ["smollm2", "qwen05"]:
    for rnd in [1, 2]:
        for w in ["base", "work"]:
            n = f"full-{m}-{w}-{rnd}"
            r = load(n)
            if not r:
                print(n, "missing")
                continue
            ref.setdefault(m, ids(r))
            same = ids(r) == ref[m]
            print(f"{n:22s} {full_line(r)} ids_same={same}")
    for spt in ["spt2", "spt4", "thr12"]:
        n = f"{spt}-{m}"
        r = load(n)
        if r:
            print(f"{n:22s} {full_line(r)} ids_same={ids(r) == ref.get(m)}")
    for kind in ["tok-{m}-base", "tok-{m}-work", "sub64-{m}", "sub128-{m}"]:
        vals = []
        for rnd in [1, 2, 3]:
            r = load(kind.format(m=m) + f"-{rnd}")
            if r:
                vals.append(r["ttft_ms"])
        name = kind.format(m=m)
        if vals:
            print(f"{name:22s} ttft {sorted(vals)} median {sorted(vals)[len(vals)//2]:.0f} ms")
