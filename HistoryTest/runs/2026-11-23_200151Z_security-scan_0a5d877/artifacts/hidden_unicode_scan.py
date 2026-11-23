"""Scratch scanner (not committed): fail (exit 1) when a text file holds hidden or reordering characters.

Looks for the bidirectional embeddings and overrides U+202A..U+202E, the isolates U+2066..U+2069, the line and
paragraph separators U+2028 and U+2029, the zero-width and direction marks U+200B..U+200F and the byte order mark
U+FEFF (the characters of the "Trojan Source" research; CWE-451). The pattern is written with escapes, so this file
itself holds none of them.
Usage: python3 -I hidden_unicode_scan.py [--known FILE]... PATH... where each PATH is a file or a folder (folders
are walked; the folders node_modules, dist, build, target and .git are skipped). Files that are not UTF-8 text are
skipped and counted. Every argument must exist (exit 2 otherwise), so a mistyped path cannot pass silently.
--known FILE names a file that is known to hold such characters on purpose and has been reviewed (for example an
archived copy of an older scanner whose pattern held them raw): it is still scanned and listed as "known", but does
not fail the scan. A --known file that holds none of them is reported, so the list cannot go stale unnoticed.
"""
import os
import re
import sys

PAT = re.compile("[‪-‮⁦-⁩  ​-‏﻿]")
SKIP_DIRS = {"node_modules", "dist", "build", "target", ".git"}
args, known = [], set()
it = iter(sys.argv[1:])
for a in it:
    if a == "--known":
        k = next(it, None)
        if not k or not os.path.isfile(k):
            print("--known needs an existing file: %s" % k)
            sys.exit(2)
        known.add(os.path.normpath(k))
    else:
        args.append(a)


def files(paths):
    """Yield every file named or found under the given paths."""
    for top in paths:
        if os.path.isfile(top):
            yield top
        elif os.path.isdir(top):
            for dp, dn, fn in os.walk(top):
                dn[:] = sorted(d for d in dn if d not in SKIP_DIRS)
                for f in sorted(fn):
                    yield os.path.join(dp, f)
        else:
            print("no such file or folder: %s" % top)
            sys.exit(2)


found = scanned = skipped = 0
known_hits = set()
for path in files(args):
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
    except (UnicodeDecodeError, OSError):
        skipped += 1
        continue
    scanned += 1
    hits = sorted({"U+%04X" % ord(c) for c in PAT.findall(text)})
    if hits:
        if os.path.normpath(path) in known:
            known_hits.add(os.path.normpath(path))
            print("known (reviewed): %s: %s" % (path, " ".join(hits)))
        else:
            found += 1
            print("%s: %s" % (path, " ".join(hits)))
stale = sorted(known - known_hits)
for k in stale:
    print("--known file without hidden characters, or not under the scanned paths: %s" % k)
print("scanned %d text files (%d binary or unreadable files skipped), %d with hidden characters, %d known"
      % (scanned, skipped, found, len(known_hits)))
sys.exit(1 if found or stale else 0)
