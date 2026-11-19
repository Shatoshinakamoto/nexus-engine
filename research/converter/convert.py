#!/usr/bin/env python3
"""File: research/converter/convert.py
Security: Validates untrusted GGUF data and bounds work (CWE-20, CWE-400).

Purpose: CLI front-end for the GGUF ingestion prototype (roadmap N2). Reads a
GGUF file — including the blobs an Ollama install keeps under
`~/.ollama/models/blobs` — dequantises a few tensors and reports exactly what a
ternary conversion would cost in fidelity and bytes.

This is an *inspection* tool: it never writes a model file. Writing the `.nexus`
container is the next milestone, and is tracked in docs/roadmap/NXLLM-ROADMAP.md.

Usage:
    python3 research/converter/convert.py --input model.gguf
    python3 research/converter/convert.py --input blob --max-tensors 8 --json report.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gguf_reader as G  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Inspect a GGUF/Ollama blob and report ternary conversion cost")
    parser.add_argument("--input", required=True, help="path to a .gguf file or an Ollama blob")
    parser.add_argument("--max-tensors", type=int, default=4, help="how many tensors to dequantise (default 4)")
    parser.add_argument("--json", help="also write the full report to this path")
    args = parser.parse_args(argv)

    path = Path(args.input)
    if not path.is_file():
        print(f"error: {path} is not a file", file=sys.stderr)
        return 2

    try:
        report = G.convert_file(path, max_tensors=max(1, args.max_tensors))
    except G.UnsupportedType as error:
        print(f"error: {error}", file=sys.stderr)
        return 3
    except G.GgufError as error:
        print(f"error: {error}", file=sys.stderr)
        return 4

    describe = report["describe"]
    print(f"{path.name}  ·  {describe['architecture']}  ·  GGUF v{describe['version']}")
    print(f"tensors: {describe['tensors']}  ·  elements: {describe['elements']:,}  ·  types: {describe['types']}")
    if describe["unsupported_types"]:
        print(f"unsupported for conversion: {', '.join(describe['unsupported_types'])}")
    print()
    print(f"{'tensor':<34}{'src':>8}{'elems':>10}{'alpha':>10}{'zero%':>8}{'packed':>9}{'cos':>8}{'mse':>11}")
    for tensor in report["tensors"]:
        print(
            f"{tensor['name'][:33]:<34}{tensor['source_type']:>8}{tensor['elements']:>10,}"
            f"{tensor['alpha']:>10.4f}{tensor['sparsity'] * 100:>7.1f}%{tensor['packed_bytes']:>9,}"
            f"{tensor['fidelity']['cosine']:>8.4f}{tensor['fidelity']['mse']:>11.6f}"
        )
    if report["skipped"]:
        print(f"\nskipped {len(report['skipped'])} tensor(s) in unsupported formats")
    print("\nNote: this inspects and measures; it does not write a .nexus model yet.")

    if args.json:
        Path(args.json).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"report written to {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
