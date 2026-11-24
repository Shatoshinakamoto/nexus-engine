"""Scratch wrapper (not committed): the hidden-character scan with its controls, recorded as one run.

1. Controls in a private temporary folder: a file holding U+202E and U+FEFF must fail the scan (exit 1); the same
   file named with --known must pass (exit 0); a missing path must stop the scan (exit 2). These show the scanner
   finds what it looks for, so a scanner that silently passes (as the archived 4eeb097 one did for file arguments)
   cannot go unnoticed.
2. The scanner scans itself (exit 0): it must hold none of the characters it looks for.
3. The real scan of the given --known files and paths, from the current folder.
Exit 0 only when every control behaves as expected and the real scan passes; 1 otherwise.
Usage: python3 -I hidden_scan_controls.py <scanner.py> [--known FILE]... PATH...
Security: argument lists only, no shell (CWE-78); the control file lives in a mkdtemp folder (mode 0700) that is
removed afterwards (CWE-377); the control characters are built with chr(), so this file holds none of them.
"""
import os
import subprocess
import sys
import tempfile

scanner = os.path.abspath(sys.argv[1])
rest = sys.argv[2:]


def scan(argv, cwd=None):
    """Run the scanner with argv (list of str) in cwd; print its output and return its exit code."""
    p = subprocess.run([sys.executable, "-I", scanner] + argv, cwd=cwd, capture_output=True, text=True, timeout=600)
    sys.stdout.write(p.stdout + p.stderr)
    return p.returncode


ok = True
with tempfile.TemporaryDirectory() as tmp:
    with open(os.path.join(tmp, "control.txt"), "w", encoding="utf-8") as f:
        f.write("left" + chr(0x202E) + "right" + chr(0xFEFF) + "\n")
    for label, argv, want in [("control: file with U+202E and U+FEFF", ["control.txt"], 1),
                              ("control: the same file named as known", ["--known", "control.txt", "control.txt"], 0),
                              ("control: missing path", ["no-such-path"], 2)]:
        print("== %s (expect exit %d)" % (label, want))
        got = scan(argv, cwd=tmp)
        print("exit %d: %s" % (got, "as expected" if got == want else "UNEXPECTED"))
        ok = ok and got == want
print("== the scanner scans itself (expect exit 0)")
got = scan([scanner])
print("exit %d: %s" % (got, "as expected" if got == 0 else "UNEXPECTED"))
ok = ok and got == 0
print("== the scan")
got = scan(rest)
print("exit %d" % got)
ok = ok and got == 0
print("controls and scan: %s" % ("pass" if ok else "FAIL"))
sys.exit(0 if ok else 1)
