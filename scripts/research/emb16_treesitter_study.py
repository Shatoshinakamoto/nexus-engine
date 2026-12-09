#!/usr/bin/env python3
"""EMB-16 study: do the code graph's hand-written scanners miss symbols that a real parser finds?

Purpose:
    The plan row EMB-16 (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md) says to switch the code graph to
    tree-sitter only if the line-based scanners in crates/nexus-embodb/src/codegraph.rs miss symbols on a
    measured corpus. This script measures that. For each source root it indexes the files with
    `nexus-embodb mcp --code-root ROOT --code-db DB` (stdin closed, so it only indexes), parses the same files
    with tree-sitter, and compares the definitions each one finds.

Inputs:
    Source roots on the command line (trusted: the developer's own checkouts) and the built `nexus-embodb` binary.
Outputs:
    A JSON report on stdout: recall (reference definitions the scanner also found), precision (scanner symbols a
    reference definition backs), per language and kind, with up to 15 example misses each.

Matching:
    A reference definition (path, name, line) counts as found when the scanner has a symbol with the same path and
    name whose [start_line, end_line] contains that line. Each scanner symbol backs at most one reference.

Security:
    Read-only over the given roots; the index database goes to a fresh temporary folder (mkdtemp, 0700) that is
    removed afterwards. No network. The binary is run with an argument list (no shell, CWE-78).

Dependencies (study only, never shipped): tree-sitter 0.25.2 and the grammar wheels tree-sitter-rust 0.24.2,
    -python 0.25.0, -javascript 0.25.0, -typescript 0.23.2, -go 0.25.0 from PyPI, installed in a throwaway
    virtualenv.
"""

import argparse
import collections
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

import tree_sitter as ts
import tree_sitter_go
import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_rust
import tree_sitter_typescript

LANGS = {
    "rust": ts.Language(tree_sitter_rust.language()),
    "python": ts.Language(tree_sitter_python.language()),
    "javascript": ts.Language(tree_sitter_javascript.language()),
    "typescript": ts.Language(tree_sitter_typescript.language_typescript()),
    "tsx": ts.Language(tree_sitter_typescript.language_tsx()),
    "go": ts.Language(tree_sitter_go.language()),
}
EXT = {
    ".rs": "rust", ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".ts": "typescript", ".tsx": "tsx", ".go": "go",
}
FAMILY = {"rust": "rust", "python": "python", "javascript": "js", "typescript": "js", "tsx": "js", "go": "go"}

# Node types that define a named symbol, per grammar family, mapped to a comparable kind.
RUST = {
    "function_item": "fn", "function_signature_item": "fn", "struct_item": "struct", "enum_item": "enum",
    "trait_item": "trait", "mod_item": "mod", "type_item": "type", "const_item": "const", "static_item": "static",
    "union_item": "union", "macro_definition": "macro", "impl_item": "impl",
}
PY = {"function_definition": "def", "class_definition": "class"}
JS = {
    "function_declaration": "function", "generator_function_declaration": "function", "class_declaration": "class",
    "abstract_class_declaration": "class", "interface_declaration": "interface", "enum_declaration": "enum",
    "type_alias_declaration": "type", "method_definition": "method",
}
GO = {"function_declaration": "func", "method_declaration": "method", "type_spec": "type"}


def node_text(src, n):
    """UTF-8 text of a node (None-safe)."""
    return src[n.start_byte:n.end_byte].decode("utf-8", "replace") if n is not None else None


def impl_name(src, n):
    """Type name of a Rust impl: the last path segment of its `type` field, without generics or references."""
    t = n.child_by_field_name("type")
    while t is not None and t.type in ("generic_type", "reference_type", "scoped_type_identifier", "pointer_type"):
        if t.type == "generic_type":
            t = t.child_by_field_name("type")
        elif t.type == "scoped_type_identifier":
            t = t.child_by_field_name("name")
        else:
            t = t.child_by_field_name("type")
    return node_text(src, t)


def defs(lang, src):
    """Yields (kind, name, 1-based line) of every named definition in one file."""
    tree = ts.Parser(LANGS[lang]).parse(src)
    fam = FAMILY[lang]
    table = {"rust": RUST, "python": PY, "js": JS, "go": GO}[fam]
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        stack.extend(reversed(n.children))
        kind = table.get(n.type)
        name = None
        if kind == "impl":
            name = impl_name(src, n)
        elif kind:
            name = node_text(src, n.child_by_field_name("name"))
        elif fam == "js" and n.type == "variable_declarator":
            v = n.child_by_field_name("value")
            if v is not None and v.type in ("arrow_function", "function_expression", "function", "generator_function"):
                kind, name = "function", node_text(src, n.child_by_field_name("name"))
        if kind and name:
            yield kind, name, n.start_point[0] + 1


def index(binary, root, db):
    """Builds the scanner index for `root` into `db` and returns the seconds it took."""
    t = time.time()
    subprocess.run([binary, "mcp", "--code-root", root, "--code-db", db], stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, check=True, timeout=1800)
    return time.time() - t


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--bin", required=True, help="path to the nexus-embodb binary")
    ap.add_argument("roots", nargs="+", help="source roots to compare")
    a = ap.parse_args()
    tmp = tempfile.mkdtemp(prefix="emb16-")
    report = {"roots": [], "by_lang": {}, "by_kind": {}}
    tot = collections.Counter()
    misses = collections.defaultdict(list)
    extras = collections.defaultdict(list)
    try:
        for k, root in enumerate(a.roots):
            db = os.path.join(tmp, f"cg{k}.db")
            secs = index(a.bin, root, db)
            con = sqlite3.connect(db)
            scan = collections.defaultdict(list)
            for path, name, kind, s, e in con.execute("SELECT path, name, kind, start_line, end_line FROM symbols"):
                scan[(path, name)].append([s, e, kind, False])
            files = [r[0] for r in con.execute("SELECT path FROM files")]
            con.close()
            ts_secs = 0.0
            for rel in files:
                lang = EXT.get(os.path.splitext(rel)[1])
                if not lang:
                    continue
                with open(os.path.join(root, rel), "rb") as f:
                    src = f.read()
                t = time.time()
                found = list(defs(lang, src))
                ts_secs += time.time() - t
                fam = FAMILY[lang]
                for kind, name, line in found:
                    tot[(fam, kind, "ref")] += 1
                    hit = None
                    for cand in scan.get((rel, name), []):
                        if not cand[3] and cand[0] <= line <= cand[1]:
                            hit = cand
                            break
                    if hit:
                        hit[3] = True
                        tot[(fam, kind, "found")] += 1
                    elif len(misses[(fam, kind)]) < 15:
                        misses[(fam, kind)].append(f"{os.path.basename(root)}/{rel}:{line} {name}")
                    elif True:
                        pass
            for (path, name), lst in scan.items():
                fam = FAMILY.get(EXT.get(os.path.splitext(path)[1], ""), "?")
                for s, e, kind, used in lst:
                    tot[(fam, "_all", "scan")] += 1
                    if used:
                        tot[(fam, "_all", "scan_backed")] += 1
                    elif len(extras[(fam, kind)]) < 10:
                        extras[(fam, kind)].append(f"{os.path.basename(root)}/{path}:{s} {name}")
            report["roots"].append({"root": os.path.basename(os.path.abspath(root)), "files": len(files),
                                    "scanner_index_s": round(secs, 2), "tree_sitter_parse_s": round(ts_secs, 2)})
        fams = sorted({f for f, _, _ in tot})
        for fam in fams:
            ref = sum(v for (f, k, t), v in tot.items() if f == fam and t == "ref")
            fnd = sum(v for (f, k, t), v in tot.items() if f == fam and t == "found")
            sc = tot[(fam, "_all", "scan")]
            sb = tot[(fam, "_all", "scan_backed")]
            report["by_lang"][fam] = {"reference_defs": ref, "found": fnd,
                                      "recall": round(fnd / ref, 4) if ref else None,
                                      "scanner_symbols": sc, "backed": sb,
                                      "precision": round(sb / sc, 4) if sc else None}
        for (fam, kind, t), v in sorted(tot.items()):
            if t == "ref":
                f = tot[(fam, kind, "found")]
                report["by_kind"][f"{fam}.{kind}"] = {"reference_defs": v, "found": f, "recall": round(f / v, 4),
                                                      "examples_missed": misses.get((fam, kind), [])}
        report["unbacked_examples"] = {f"{f}.{k}": v for (f, k), v in extras.items()}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    json.dump(report, sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
