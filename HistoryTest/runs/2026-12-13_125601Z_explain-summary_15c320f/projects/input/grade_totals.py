#!/usr/bin/env python3
"""NTI-135: totals of the sentence-by-sentence grades (grades/*.json, written by reading each kept sentence
against its diff). Reads local JSON only."""
import json
import sys
from collections import Counter
from pathlib import Path

t = Counter()
for f in sorted(Path(sys.argv[1]).glob("*.json")):
    g = json.loads(f.read_text())
    k = Counter(i[1] for i in g["items"])
    t += k
    print(g["commit"], dict(k), len(g["items"]))
n = sum(t.values())
print(f"TOTAL {dict(t)} items {n}: no false claim {100 * (t['correct'] + t['vague']) / n:.1f}% "
      f"(correct + vague), strictly correct {100 * t['correct'] / n:.1f}%")
