"""Scratch check (not committed): does .gitleaksignore hide only reviewed findings?

Runs gitleaks once WITH the repository's ignore list and once WITHOUT it, redaction on, and compares every finding's
`file:rule:line` with the entries of .gitleaksignore. Passes (exit 0) only when the scan with the list has no
finding, and the scan without it has at least one finding and every finding is a reviewed entry; exit 1 otherwise
(a finding nobody reviewed, a finding the list does not hide, or no finding at all, which would make the entries
stale for this kind of scan).

Why a clone: gitleaks 8.30.1 always reads `.gitleaksignore` from the folder it scans, in addition to the file named
by --gitleaks-ignore-path (cmd/root.go, `filepath.Join(source, ".gitleaksignore")`). A scan of the repository's
commits scans the repository folder, so --gitleaks-ignore-path /nonexistent alone does NOT turn the list off there
(the first version of this check, archived with 2026-11-23_200018Z_security-scan_0a5d877, relied on it). The git mode
therefore scans a clone made without a checkout: it shares the repository's objects but has no working files, so no
.gitleaksignore. Both of its scans use that clone, so the list is the only difference between them.
Usage, from the repository root:
  python3 -I check_gitleaks_ignore.py <gitleaks> git          the branch's commits (SCAN_BASE..HEAD)
  python3 -I check_gitleaks_ignore.py <gitleaks> dir <path>   a folder of tracked files, as gitleaks dir sees it
Security: fixed argument lists, no shell (CWE-78); --redact keeps any secret out of the output and report (CWE-532);
the clone lives in a mkdtemp folder (mode 0700) that is removed afterwards (CWE-377); the repository is only read.
"""
import json
import os
import subprocess
import sys
import tempfile

gitleaks, mode = sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else ""
REPO = os.getcwd()
IGNORE = os.path.join(REPO, ".gitleaksignore")
with open(IGNORE, encoding="utf-8") as f:
    reviewed = {line.strip() for line in f if line.strip() and not line.startswith("#")}


def git(*argv):
    """Run git with argv (str) in the repository and return its stripped output; raise on failure."""
    return subprocess.run(["git"] + list(argv), cwd=REPO, check=True, capture_output=True, text=True).stdout.strip()


def scan(label, target, ignore_path, tmp):
    """Run gitleaks on target (list of str) with --gitleaks-ignore-path ignore_path; print and return the findings."""
    report = os.path.join(tmp, label + ".json")
    p = subprocess.run([gitleaks] + target + ["--no-banner", "--no-color", "--redact", "--gitleaks-ignore-path",
                                              ignore_path, "--report-format", "json", "--report-path", report],
                       capture_output=True, text=True, timeout=600)
    print("== %s: gitleaks %s --gitleaks-ignore-path %s" % (label, " ".join(target), ignore_path))
    sys.stdout.write(p.stdout + p.stderr)
    print("gitleaks exit code: %d" % p.returncode)
    if p.returncode not in (0, 1):
        sys.exit(1)
    with open(report, encoding="utf-8") as f:
        findings = json.load(f)
    for item in findings:
        fp = "%s:%s:%s" % (item["File"], item["RuleID"], item["StartLine"])
        where = ("commit %s " % item["Commit"][:7]) if item.get("Commit") else ""
        # An entry may name one commit (gitleaks' own "commit:file:rule:line" form) or every commit.
        item["_ok"] = fp in reviewed or ("%s:%s" % (item.get("Commit", ""), fp)) in reviewed
        print("finding: %s%s -> %s" % (where, fp, "reviewed entry" if item["_ok"] else "NOT REVIEWED"))
    print("%d finding(s)" % len(findings))
    return findings


with tempfile.TemporaryDirectory() as tmp:
    if mode == "git" and len(sys.argv) == 3:
        base, head = git("rev-parse", os.environ.get("SCAN_BASE", "origin/main")), git("rev-parse", "HEAD")
        clone = os.path.join(tmp, "clone")
        # SECURITY: a clone without a checkout has no working files, so gitleaks finds no .gitleaksignore in the
        # folder it scans; --shared borrows the objects read-only instead of copying them.
        subprocess.run(["git", "clone", "--quiet", "--no-checkout", "--shared", REPO, clone], check=True)
        for name in (".gitleaksignore", ".gitleaks.toml"):
            if os.path.exists(os.path.join(clone, name)):
                sys.exit("the clone holds %s; the check would not be valid" % name)
        print("commits %s..%s (SCAN_BASE..HEAD), scanned in a clone without a checkout" % (base[:7], head[:7]))
        target = ["git", "--log-opts=%s..%s" % (base, head), clone]
    elif mode == "dir" and len(sys.argv) == 4 and os.path.isdir(sys.argv[3]):
        if os.path.exists(os.path.join(sys.argv[3], ".gitleaksignore")):
            sys.exit("%s holds its own .gitleaksignore, which gitleaks always reads; the check would not be valid"
                     % sys.argv[3])
        target = ["dir", sys.argv[3]]
    else:
        sys.exit("usage: check_gitleaks_ignore.py <gitleaks> git | dir <folder>")
    with_list = scan("with-list", target, IGNORE, tmp)
    without_list = scan("without-list", target, "/nonexistent", tmp)
all_ok = all(i["_ok"] for i in without_list)
ok = not with_list and bool(without_list) and all_ok
print("with the list: %d finding(s); without it: %d, %s" % (
    len(with_list), len(without_list),
    "none: the ignore entries make no difference to this scan" if not without_list else
    ("every one a reviewed entry" if all_ok else "some NOT REVIEWED")))
print("check: %s" % ("pass" if ok else "FAIL"))
sys.exit(0 if ok else 1)
