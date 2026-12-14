#!/usr/bin/env python3
"""bsl10_profile.py — BSL-10: build an expert profile from a MoE routing trace.

Purpose
    `nexus-runtime` writes a routing trace when `NEXUS_EXPERT_TRACE=<new file>` is set (one line per routing step:
    ``layer e1 e2 ...``). This script ranks each layer's experts by how often they were routed over the whole trace
    and writes the profile that `NEXUS_EXPERT_PROFILE=<file>` loads to fill the BSL-9 expert tier at start
    (format ``nexus-expert-profile-v1``, see docs/features/expert-tier.md).

Inputs / outputs / trust boundaries
    Input: one or more trace files chosen by the operator (local, read-only, size-capped). Output: one new JSON file
    (never overwrites: exclusive create, mode 0600). No network, no subprocesses.

Security controls
    - CWE-400: each trace is read up to 2 GiB / 50 M lines; ids above 65,535 and layers above 4,095 are skipped.
    - CWE-20: every token is parsed as a non-negative integer; malformed lines are skipped.
    - CWE-73 / CWE-59: the output is created with O_CREAT|O_EXCL (a planted file or final symlink is refused).

Attribution: the expert profile idea follows Basalt (https://github.com/jesdga95/basalt, MIT, (c) 2026 Jesús Gulfo).

Usage
    python3 -I scripts/research/bsl10_profile.py --out profile.json TRACE [TRACE ...]
"""

from __future__ import annotations

import argparse
import collections
import json
import os
import sys

MAX_BYTES = 2 << 30
MAX_LINES = 50_000_000
FORMAT = "nexus-expert-profile-v1"


def count_trace(path: str, counts: dict[int, collections.Counter]) -> int:
    """Adds the routing counts of one trace file to ``counts``; returns the lines used."""
    used = 0
    read = 0
    with open(path, "rb") as f:
        for n, raw in enumerate(f):
            read += len(raw)
            # SECURITY: hard caps on bytes and lines (CWE-400).
            if n >= MAX_LINES or read > MAX_BYTES:
                break
            parts = raw.split()
            if len(parts) < 2 or not all(p.isdigit() for p in parts):
                continue  # SECURITY: allow-list parse, digits only (CWE-20)
            layer, ids = int(parts[0]), [int(p) for p in parts[1:]]
            if layer > 4095:
                continue
            c = counts.setdefault(layer, collections.Counter())
            for e in ids:
                if e <= 65535:
                    c[e] += 1
            used += 1
    return used


def build(paths: list[str]) -> dict:
    """Returns the profile document for the given trace files."""
    counts: dict[int, collections.Counter] = {}
    steps = sum(count_trace(p, counts) for p in paths)
    layers = {
        str(layer): [e for e, _ in sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))]
        for layer, c in sorted(counts.items())
    }
    return {"format": FORMAT, "source": "nexus-expert-trace", "tokens": steps, "layers": layers}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", required=True, help="new profile file to create (must not exist)")
    ap.add_argument("traces", nargs="+", help="routing trace files from NEXUS_EXPERT_TRACE")
    a = ap.parse_args(argv)
    doc = build(a.traces)
    # SECURITY: exclusive create, private mode; never follows or overwrites an existing path (CWE-73 / CWE-59).
    fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(doc, f, separators=(",", ":"))
    print(json.dumps({"out": a.out, "routing_steps": doc["tokens"], "layers": len(doc["layers"])}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
