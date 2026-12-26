#!/usr/bin/env python3
"""File: scripts/sitelearn_dbrt_parity.py

Purpose (plan row SL-9)
    Parity check: proves that a `.dbrt` file written by the Rust exporter
    (`nexus-catdb export-dbrt`, crates/nexus-catdb/src/dbrt_export.rs) is the same model the
    arena-nexus-engine Python reference builds from the same catdb file, and that arena's own
    `dbrt.runtime.Runtime` opens it and routes with it.

How
    1. Reads the NEXUS catdb file read-only (fixed SELECTs, `trusted_schema=OFF`).
    2. Re-derives the equal-depth leaves independently (`.self` residual leaves, `.` padding).
    3. Builds the reference with arena's own `tree.build`, `train.compile_fused`,
       `lindex.build` and `model.token_hash`.
    4. Opens the Rust file with arena `store.TensorFile(verify="full")` (every tensor SHA-256)
       and compares every tensor (weights to 1e-12 relative, integers exactly).
    5. Opens it with arena `runtime.Runtime` and classifies each `--query CATEGORY=TEXT`,
       printing the greedy and flat answers.

Trust boundary
    Inputs are the person's own files. The arena package is imported from `--arena` (a path the
    person chose); run with `python3 -I` so nothing else on sys.path is picked up.

Security
    Read-only SQLite URI (CWE-89 not reachable: no user values in SQL); no network; output is
    JSON on stdout. Exit 0 = parity holds, 1 = mismatch, 2 = usage error.

Dependencies
    numpy (arena dbrt needs it; 2.5.3 in the cloud image), Python stdlib sqlite3.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

PAD, SELF = ".", ".self"


def reference(catdb: Path, category: str | None, arena: Path):
    """Build the reference tensors with arena's own code from the catdb file."""
    sys.path.insert(0, str(arena))
    import numpy as np
    from dbrt import lindex, train, tree as tree_mod
    from dbrt.model import token_hash

    con = sqlite3.connect(catdb.resolve().as_uri() + "?mode=ro", uri=True)
    con.execute("PRAGMA trusted_schema=OFF")
    con.execute("PRAGMA query_only=ON")
    nodes = con.execute("SELECT id, parent, path FROM node ORDER BY id").fetchall()
    if category:
        root = next(i for i, _, p in nodes if p == category)
        pre = category + "/"
        rel = {root: ()}
        rel.update({i: tuple(p[len(pre):].split("/")) for i, _, p in nodes if p.startswith(pre)})
    else:
        root = 1
        rel = {i: (tuple(p.split("/")) if p else ()) for i, _, p in nodes}
    kids = {}
    for i, par, _ in nodes:
        if i in rel and i != root and par is not None:
            kids.setdefault(par, []).append(i)
    cnt = {}
    for i in rel:
        cnt[i] = {t: c for t, c in con.execute(
            "SELECT token, count FROM node_token WHERE node = ? AND count > 0", (i,)) if t.isascii() and t}
    con.close()
    vocab = sorted({t for m in cnt.values() for t in m})
    tid = {t: k for k, t in enumerate(vocab)}
    leaves = {}
    for i, segs in rel.items():
        ch = kids.get(i, [])
        if not ch:
            path = segs if segs else (SELF,)
            leaf = dict(cnt[i])
        else:
            leaf = {t: c - sum(cnt[k].get(t, 0) for k in ch) for t, c in cnt[i].items()}
            leaf = {t: c for t, c in leaf.items() if c > 0}
            path = segs + (SELF,)
        if leaf:
            leaves[path] = leaf
    depth = max(len(p) for p in leaves)
    padded = {p + (PAD,) * (depth - len(p)): c for p, c in leaves.items()}
    tr = tree_mod.build(list(padded))
    V = len(vocab)
    C = np.zeros((len(tr.names), V))
    for li, n in enumerate(tr.leaves):
        row = np.zeros(V)
        for t, c in padded[tuple(tr.paths[n].split("/"))].items():
            row[tid[t]] = c
        x = n
        while True:
            C[x] += row
            if x == 0:
                break
            x = tr.parent[x]
    F = train.compile_fused(C, tr, 1.0)
    hashes = np.array([token_hash(w) for w in vocab], np.uint64)
    order = np.argsort(hashes, kind="stable")
    hs = hashes[order]
    li = lindex.build(hs, 32)
    ref = {"fused": F, "vocab/hash": hs, "vocab/id": order.astype(np.int64),
           "vocab/blob": np.frombuffer("".join(vocab[i] for i in order).encode(), np.uint8),
           "vocab/off": np.concatenate([[0], np.cumsum([len(vocab[i]) for i in order])]).astype(np.int64),
           "lindex/first_key": li["first_key"], "lindex/slope": li["slope"], "lindex/first_pos": li["first_pos"],
           "temps": np.ones(tr.depth)}
    for p in tr.kids:
        a, b = tr.groups[p]
        ref[f"expert/{p}"] = F[:, a:b]
    return ref, [tr.paths[n] for n in tr.leaves]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[3])
    ap.add_argument("--catdb", required=True, type=Path)
    ap.add_argument("--dbrt", required=True, type=Path)
    ap.add_argument("--arena", required=True, type=Path, help="arena-nexus-engine/dbrt directory")
    ap.add_argument("--category")
    ap.add_argument("--query", action="append", default=[], help="CATEGORY=TEXT")
    a = ap.parse_args()
    import numpy as np
    ref, leaf_paths = reference(a.catdb, a.category, a.arena)
    from dbrt import runtime, store
    tf = store.TensorFile(a.dbrt, verify="full")
    out = {"tensors": len(tf.entries), "mismatch": []}
    if sorted(tf.entries) != sorted(ref):
        out["mismatch"].append({"names": sorted(set(tf.entries) ^ set(ref))})
    for name, want in ref.items():
        if name not in tf.entries:
            continue
        got = np.asarray(tf[name])
        rtol = 1e-6 if got.dtype == np.float32 else 1e-12
        same = got.shape == want.shape and (np.allclose(got, want, rtol=rtol, atol=0)
                                             if got.dtype.kind == "f" else np.array_equal(got, want))
        if not same:
            out["mismatch"].append({"tensor": name})
    out["leaf_paths_equal"] = list(tf.meta["leaf_paths"]) == leaf_paths
    tf.close()
    rt = runtime.Runtime(a.dbrt, verify="full")
    res = []
    for q in a.query:
        want, text = q.split("=", 1)
        g = rt.classify(text, decode="greedy").path
        f = rt.classify(text, decode="flat").path
        clean = lambda p: "/".join(s for s in p.split("/") if s not in (PAD, SELF))  # noqa: E731
        res.append({"want": want, "greedy": clean(g), "flat": clean(f)})
    out["queries"] = res
    out["greedy_hits"] = sum(r["greedy"] == r["want"] for r in res)
    out["ok"] = not out["mismatch"] and out["leaf_paths_equal"]
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
