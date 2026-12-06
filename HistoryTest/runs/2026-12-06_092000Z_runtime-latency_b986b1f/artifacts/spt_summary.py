"""Median per setting of the LAT-A12 shards-per-thread runs in a folder (argv[1]); checks token ids match."""
import json
import pathlib
import statistics
import sys

d = pathlib.Path(sys.argv[1])
for m in ["smollm2", "qwen05"]:
    ref = None
    for spt in [1, 2, 4]:
        rows = {"p64": [], "p512": [], "p1536": [], "short": [], "long": [], "sampled": []}
        same = True
        for rnd in [1, 2, 3]:
            p = d / f"spt{spt}-{m}-{rnd}.json"
            txt = p.read_text(encoding="utf-8").strip()
            if not txt:
                continue
            r = json.loads(txt)
            for k, x in zip(["p64", "p512", "p1536"], r["prefill"]):
                rows[k].append(x["ttft_ms"])
            ids = {}
            for x in r["decode"]:
                key = {"decode_short": "short", "decode_long": "long", "sampled": "sampled"}[x["row"]]
                rows[key].append(x["tok_s"])
                ids[x["row"]] = x["token_ids"]
            ref = ref or ids
            same &= ids == ref
        med = {k: statistics.median(v) for k, v in rows.items() if v}
        print(
            f"{m} spt{spt}: prefill {med['p64']:.0f}/{med['p512']:.0f}/{med['p1536']:.0f} ms | "
            f"short {med['short']:.1f} long {med['long']:.1f} sampled {med['sampled']:.1f} tok/s | "
            f"all short {[round(v, 1) for v in rows['short']]} long {[round(v, 1) for v in rows['long']]} ids_same={same}"
        )
