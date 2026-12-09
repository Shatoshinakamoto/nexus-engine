#!/usr/bin/env python3
"""File: scripts/research/lrn_studies.py

Purpose
    The two [study] rows of the self-learning database plan (docs/roadmap/DB-SELF-LEARNING-PLAN.md), measured
    before anything is built (owner rule 2026-12-06: build only what a measurement shows helps).

    LRN-5  Fix ranking. A failure kind has several candidate fixes with different (unknown) success rates. Policies
           pick which fix to show next: "latest" (the last fix recorded, what lessons.rs does today), "most
           verified" (highest success count), "posterior mean" ((s+1)/(s+f+2), deterministic) and Thompson sampling over Beta(successes+1, failures+1).
           Measured: success rate of the shown fix over time, averaged over many simulated lessons.

    LRN-10 Near-duplicate error clustering. Errors are generated from templates where a *name* changes (package,
           column, host) as well as numbers/paths. Exact normalized shapes (lessons.rs today) split them by name;
           MinHash-style Jaccard over word 3-shingles merges near-duplicates. Measured: pairwise precision and
           recall against the template labels, for several thresholds, with a "different template, similar words"
           hard-negative set so over-merging shows up.

Trust boundary
    Synthetic, deterministic data (fixed seeds); no input files, no network. Results print as JSON.

Security
    Nothing is read or written besides stdout. Stdlib only.
"""
from __future__ import annotations

import json
import random
import re


# ----------------------------------------------------------------------------------------------- LRN-5
def fix_ranking(lessons: int = 2000, steps: int = 30, seed: int = 7) -> dict:
    rng = random.Random(seed)
    res = {"latest": 0, "most_verified": 0, "posterior_mean": 0, "thompson": 0}
    best_possible = 0.0
    for _ in range(lessons):
        k = rng.randint(2, 4)
        p = [rng.uniform(0.1, 0.95) for _ in range(k)]
        best_possible += max(p) * steps
        # Fixes arrive in random order over the first steps (agents propose them as they go).
        arrive = sorted(rng.sample(range(steps // 3), k))
        for pol in res:
            s = [0] * k
            f = [0] * k
            known: list[int] = []
            for t in range(steps):
                for i, a in enumerate(arrive):
                    if a == t:
                        known.append(i)
                if not known:
                    continue
                if pol == "latest":
                    i = known[-1]
                elif pol == "most_verified":
                    i = max(known, key=lambda j: (s[j], -f[j]))
                elif pol == "posterior_mean":
                    # Deterministic: Beta(1,1) prior mean; ties -> the newer fix (explores new proposals).
                    i = max(known, key=lambda j: ((s[j] + 1) / (s[j] + f[j] + 2), known.index(j)))
                else:
                    i = max(known, key=lambda j: rng.betavariate(s[j] + 1, f[j] + 1))
                if rng.random() < p[i]:
                    s[i] += 1
                    res[pol] += 1
                else:
                    f[i] += 1
    total = lessons * steps
    return {
        "lessons": lessons,
        "attempts_each": steps,
        "success_rate": {k: round(v / total, 4) for k, v in res.items()},
        "oracle_best_fix_rate": round(best_possible / total, 4),
    }


# ----------------------------------------------------------------------------------------------- LRN-10
TEMPLATES = [
    "no matching distribution found for {name}=={ver}",
    "could not connect to server {host} port {num} connection refused",
    "column {name} does not exist at line {num}",
    "permission denied while opening {path}",
    "module {name} has no attribute {attr}",
    "timeout after {num} ms waiting for {host}",
    "error: linker {name} not found",
    "relation {name} already exists",
]
# Hard negatives: other failures that share many words with a template above.
HARD = [
    "no matching version found for {name} in registry",
    "could not resolve host {host} name or service not known",
    "column {name} is ambiguous at line {num}",
    "permission denied for schema {name}",
]
NAMES = ["torch", "numpy", "users", "orders", "vllm", "pandas", "accounts", "cc", "gcc", "clang", "scipy", "events"]
HOSTS = ["db1.example.org", "cache.internal.example", "api.example.com", "10.0.0.5"]


def gen(rng: random.Random, tpl: str) -> str:
    return tpl.format(
        name=rng.choice(NAMES), ver=f"{rng.randint(0, 3)}.{rng.randint(0, 20)}.{rng.randint(0, 9)}",
        host=rng.choice(HOSTS), num=rng.randint(1, 99999), path=f"/srv/{rng.choice(NAMES)}/{rng.randint(1, 99)}.db",
        attr=rng.choice(["load", "Tensor", "read_csv", "run"]),
    )


def normalize(e: str) -> str:
    """Python mirror of lessons.rs normalize for these inputs (paths, numbers)."""
    words = []
    for w in e.lower().split():
        if "/" in w:
            words.append("<path>")
        else:
            words.append(re.sub(r"\d+", "#", w))
    return " ".join(words)


def shingles(s: str, n: int = 3) -> set:
    w = normalize(s).split()
    return {" ".join(w[i:i + n]) for i in range(max(1, len(w) - n + 1))}


def jaccard(a: set, b: set) -> float:
    return len(a & b) / max(1, len(a | b))


def clustering(per_template: int = 25, seed: int = 11) -> dict:
    rng = random.Random(seed)
    items = []
    for li, t in enumerate(TEMPLATES + HARD):
        for _ in range(per_template):
            items.append((li, gen(rng, t)))
    sh = [shingles(e) for _, e in items]
    shapes = [normalize(e) for _, e in items]
    n = len(items)
    out = {}

    def score(same_fn):
        tp = fp = fn = 0
        for i in range(n):
            for j in range(i + 1, n):
                truth = items[i][0] == items[j][0]
                pred = same_fn(i, j)
                tp += truth and pred
                fp += (not truth) and pred
                fn += truth and (not pred)
        prec = tp / max(1, tp + fp)
        rec = tp / max(1, tp + fn)
        return {"precision": round(prec, 4), "recall": round(rec, 4)}

    out["exact_shape"] = score(lambda i, j: shapes[i] == shapes[j])
    for th in (0.3, 0.4, 0.5, 0.6, 0.7):
        out[f"jaccard3_ge_{th}"] = score(lambda i, j, th=th: jaccard(sh[i], sh[j]) >= th)
    # Exact shape OR (same words except one slot): masks one differing token position when lengths match.
    def one_slot(i, j):
        a, b = shapes[i].split(), shapes[j].split()
        return len(a) == len(b) and sum(x != y for x, y in zip(a, b)) <= 1
    out["one_slot_differs"] = score(one_slot)
    return {"items": n, "templates": len(TEMPLATES), "hard_negative_templates": len(HARD), "pairs": out}


if __name__ == "__main__":
    print(json.dumps({"LRN-5_fix_ranking": fix_ranking(), "LRN-10_clustering": clustering()}, indent=2))
