"""Fits the Sana-Sprint planner law to the measured cells (throwaway; numbers go into media_plan.rs)."""
import json, statistics as st, sys
import numpy as np
import itertools
def nnls(A, y):
    # Three columns: try every subset and keep the best one without a negative term.
    best = (float("inf"), None)
    for n in (1, 2, 3):
        for cols in itertools.combinations(range(3), n):
            c = np.zeros(3); c[list(cols)] = np.linalg.lstsq(A[:, cols], y, rcond=None)[0]
            err = float(((A @ c - y) ** 2).sum())
            if (c >= 0).all() and err < best[0]: best = (err, c)
    return best[1], best[0]
G = 1 << 30
rows = [json.loads(l) for l in open(sys.argv[1])]
fit = [r for r in rows if r["size"][0] == r["size"][1]]
held = [r for r in rows if r not in fit]
cells = lambda r: r["size"][0] // 8 * (r["size"][1] // 8)
px = lambda r: r["size"][0] * r["size"][1]
loaded = max(r["private_gib"]["loaded"] for r in rows) * G
def poly(xs, ys):
    x = np.array(xs, float); s = x.max(); y = np.array(ys, float)
    A = np.stack([np.ones_like(x), x / s, (x / s) ** 2], 1)
    w = 1 / np.maximum(y, y.max() * 0.02)
    c, _ = nnls(A * w[:, None], y * w)
    return [c[0], c[1] / s, c[2] / s / s]
at = lambda c, x: c[0] + c[1] * x + c[2] * x * x
den = poly([cells(r) for r in fit], [max(r["private_gib"]["peak_denoise"], r["private_gib"]["peak_text"]) * G - loaded for r in fit])
dec = poly([px(r) for r in fit], [r["private_gib"]["peak_decode"] * G - loaded for r in fit])
step = poly([cells(r) for r in fit], [st.median(r["denoise_s"]) / r["steps"] for r in fit])
ds = poly([px(r) for r in fit], [st.median(r["decode_s"]) for r in fit])
enc = st.median(st.median(r["text_s"]) for r in rows); load = st.median(sum(r["load_s"].values()) for r in rows[1:])
peak = max(r["private_gib"]["peak_while_loading"] for r in rows) * G
print("resident", int(loaded), "load_peak", int(peak)); print("denoise_extra", den); print("decode_extra", dec)
print("step_s", step); print("decode_s", ds); print("encode", enc, "load", load)
for r in rows:
    m = max(peak, loaded + max(at(den, cells(r)), at(dec, px(r))))
    got = max(r["private_gib"][k] for k in ("peak_while_loading", "peak_text", "peak_denoise", "peak_decode")) * G
    t = enc + r["steps"] * at(step, cells(r)) + at(ds, px(r)); gt = st.median(r["total_s"])
    g = r["private_gib"]
    print("fit " if r in fit else "HELD", r["size"], r["steps"], f"peak {got/G:.3f} law {m/G:.3f} {100*(m/got-1):+.2f}%  time {gt:.1f} law {t:.1f} {100*(t/gt-1):+.1f}%",
          f"| text {g['peak_text']:.2f} den {g['peak_denoise']:.2f} dec {g['peak_decode']:.2f} after {g['after_painting']:.2f} | step {st.median(r['denoise_s'])/r['steps']:.2f} dec {st.median(r['decode_s']):.2f} txt {st.median(r['text_s']):.2f} load {sum(r['load_s'].values()):.1f}")
