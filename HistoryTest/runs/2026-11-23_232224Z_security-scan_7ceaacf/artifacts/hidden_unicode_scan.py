"""Scratch scanner (not committed): fail (exit 1) when a text file holds hidden or reordering characters.

Looks for the bidirectional embeddings and overrides U+202A..U+202E, the isolates U+2066..U+2069, the line and
paragraph separators U+2028 and U+2029, the zero-width and direction marks U+200B..U+200F and the byte order mark
U+FEFF (the characters of the "Trojan Source" research; CWE-451). The pattern is built at run time from the code
point numbers with chr(), so this file holds none of these characters, neither raw nor as escapes that a tool could
turn into raw characters when the file is written. Scan this file with itself to confirm it.
Usage: python3 -I hidden_unicode_scan.py [--known FILE]... PATH... where each PATH is a file or a folder (folders
are walked; the folders node_modules, dist, build, target and .git are skipped). Files that are not UTF-8 text are
skipped and counted. Every argument must exist (exit 2 otherwise), so a mistyped path cannot pass silently.
--known FILE names a file that is known to hold such characters on purpose and has been reviewed (for example an
archived copy of an older scanner whose pattern held them raw): it is still scanned and listed as "known", but does
not fail the scan. A --known file that holds none of them, or is not under the scanned paths, is reported and fails
the scan, so the list cannot go stale unnoticed.
Exit codes: 0 no unknown hits, 1 unknown hits or a stale --known entry, 2 bad arguments or a broken pattern.
Security: reads files only, never runs or imports them (CWE-94); no shell; the output names paths and code points
only, never file content, so a scanned secret cannot reach the log (CWE-532).
"""
import os
import re
import sys

# SECURITY: code points as numbers, so this file holds none of the characters it looks for (CWE-451).
RANGES = [(0x202A, 0x202E), (0x2066, 0x2069), (0x2028, 0x2029), (0x200B, 0x200F), (0xFEFF, 0xFEFF)]
CODES = {c for a, b in RANGES for c in range(a, b + 1)}
PAT = re.compile("[" + "".join("%s-%s" % (re.escape(chr(a)), re.escape(chr(b))) for a, b in RANGES) + "]")

# SECURITY: self-check before scanning: the pattern must match every listed code point and none of their neighbours,
# so a mistake in RANGES or in building the pattern stops the scan (exit 2) instead of letting it pass silently.
for c in list(range(0x2000, 0x2070)) + [0xFEFE, 0xFEFF, 0xFF00]:
    if bool(PAT.match(chr(c))) != (c in CODES):
        print("pattern self-check failed at U+%04X" % c)
        sys.exit(2)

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
if not args:
    print("usage: hidden_unicode_scan.py [--known FILE]... PATH...")
    sys.exit(2)


def files(paths):
    """Yield every file named or found under the given paths.

    paths: list of str, files or folders; folders are walked in sorted order with SKIP_DIRS left out.
    Exits with code 2 on a path that does not exist, so a mistyped argument cannot pass silently.
    """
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
    # SECURITY: report code points, not the text around them, so no file content reaches the log (CWE-532).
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
