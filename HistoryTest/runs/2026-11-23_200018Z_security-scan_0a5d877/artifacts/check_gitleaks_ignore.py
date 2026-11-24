"""Scratch check (not committed): does .gitleaksignore hide only reviewed findings?

Runs gitleaks over the branch's commits WITHOUT the ignore list, with redaction on, and compares every finding's
`file:rule:line` with the entries of .gitleaksignore. Passes (exit 0) only when there is at least one finding and
every finding is a reviewed entry; exit 1 otherwise (a finding nobody reviewed, or a stale entry when nothing is
found). Run from the repository root: python3 -I check_gitleaks_ignore.py <gitleaks binary>.
Security: fixed argument list, no shell (CWE-78); --redact keeps any secret out of the output and report (CWE-532).
"""
import json
import os
import subprocess
import sys
import tempfile

gitleaks = sys.argv[1]
with tempfile.TemporaryDirectory() as tmp:
    report = os.path.join(tmp, "report.json")
    p = subprocess.run([gitleaks, "git", "--log-opts=origin/main..HEAD", "--no-banner", "--no-color", "--redact",
                        "--gitleaks-ignore-path", "/nonexistent", "--report-format", "json", "--report-path", report],
                       capture_output=True, text=True, timeout=600)
    sys.stdout.write(p.stdout + p.stderr)
    print("gitleaks exit code: %d" % p.returncode)
    with open(report, encoding="utf-8") as f:
        findings = json.load(f)
with open(".gitleaksignore", encoding="utf-8") as f:
    reviewed = {line.strip() for line in f if line.strip() and not line.startswith("#")}
ok = bool(findings)
for item in findings:
    fp = "%s:%s:%s" % (item["File"], item["RuleID"], item["StartLine"])
    known = fp in reviewed
    ok = ok and known
    print("finding: commit %s %s -> %s" % (item["Commit"][:7], fp, "reviewed entry" if known else "NOT REVIEWED"))
print("%d finding(s) without the ignore list; %s" % (
    len(findings), "every one is a reviewed entry" if ok else
    ("none: the ignore entries may be stale" if not findings else "some are not reviewed")))
sys.exit(0 if ok else 1)
