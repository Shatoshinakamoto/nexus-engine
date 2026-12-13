"""ACC-6: paired comparison of the shipped role picker (nexus-catdb roles eval) with the NTI-76 study pickers.

Reads base-held.json / base-dev.json (shipped picker misses by line) and the archived NTI-76 per-task rows.
Prints gains, losses, exact two-sided McNemar p and a 10,000-sample paired bootstrap 95 % interval.
Local files only; no network, no code execution from the data.
"""
import json, math, random, sys
R = sys.argv[1]
for name, base, art in [('held', 'base-held.json', 'heldout-M.json'), ('dev', 'base-dev.json', 'dev-M.json')]:
    b = json.load(open(base)); miss = {m['line'] for m in b['misses']}
    a = json.load(open(R + art))['pickers']
    n = len(a['L3']['rows'])
    bo = [i + 1 not in miss for i in range(n)]
    for p in ['L1', 'L3', 'M2']:
        lo = [r['ok'] for r in a[p]['rows']]
        gain = sum(1 for x, y in zip(bo, lo) if y and not x); loss = sum(1 for x, y in zip(bo, lo) if x and not y)
        k = min(gain, loss); m = gain + loss
        pv = min(1, 2 * sum(math.comb(m, i) for i in range(k + 1)) / 2 ** m) if m else 1
        rnd = random.Random(1); ds = []
        for _ in range(10000):
            idx = [rnd.randrange(n) for _ in range(n)]
            ds.append(sum(lo[i] - bo[i] for i in idx) / n * 100)
        ds.sort()
        print(name, p, 'base', sum(bo), 'picker', sum(lo), 'n', n, 'gain', gain, 'loss', loss, 'p=%.3f' % pv,
              'delta %.2f CI [%.2f, %.2f]' % ((sum(lo) - sum(bo)) / n * 100, ds[250], ds[9749]))
