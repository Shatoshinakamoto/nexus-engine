"""Fails (exit 1) when a text file holds bidirectional controls, line/paragraph separators, zero-width characters
or a BOM. Usage: python3 -I hidden-unicode-scan.py DIR... (skips node_modules, dist, build, .git)."""
import os, re, sys
PAT = re.compile("[‪-‮⁦-⁩  ​-‏﻿]")
found = scanned = 0
for top in sys.argv[1:]:
    for dp, dn, fn in os.walk(top):
        dn[:] = [d for d in dn if d not in ("node_modules", "dist", "build", ".git")]
        for f in fn:
            p = os.path.join(dp, f)
            try:
                t = open(p, encoding="utf-8").read()
            except (UnicodeDecodeError, OSError):
                continue
            scanned += 1
            hits = sorted({hex(ord(c)) for c in PAT.findall(t)})
            if hits:
                found += 1
                print(f"{p}: {' '.join(hits)}")
print(f"scanned {scanned} text files, {found} with hidden characters")
sys.exit(1 if found else 0)
