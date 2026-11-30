#!/usr/bin/env python3
# =============================================================================
# File: scripts/verify-fourth-mode-checklist.py
# @security NIST SP 800-53 SI-7 / SI-10 / SA-11, NIST SSDF PW.8, OWASP ASVS L2 V5.1, CWE-20
# Purpose: Honesty gate for the Fourth Model Mode capability encyclopedia
#          (.md and .txt editions) and its implementation checklist.
#
#          The earlier version of this script passed only when ALL 16,860
#          capabilities were ticked `[x]`, and it checked nothing but the
#          ticks and the existence of four Rust files. That rewarded
#          documentary claims without evidence (audit 2026-11-29,
#          docs/qa/mock-audit-2026-11-29.md). This version enforces the
#          opposite rule:
#            1. Both editions list every id CAP-001..CAP-16860 exactly once.
#            2. The .md and .txt editions agree on which ids are ticked.
#            3. An id may be ticked only when the evidence file
#               docs/track2/fourth-mode-cap-evidence.json names it with an
#               existing HistoryTest/runs/<run>/RUN.md folder.
#            4. The checklist must not claim "16,860 / 16,860" again.
# Inputs:  the three documents above and the evidence JSON (all repository
#          files; no network, no user input).
# Outputs: PASS/FAIL line on stdout; exit 0 on pass, 1 on failure.
# Dependencies: Python 3 standard library only.
# =============================================================================

from pathlib import Path
import json
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
MD_PATH = ROOT / "docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md"
TXT_PATH = ROOT / "docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.txt"
CHECKLIST_PATH = ROOT / "docs/track2/FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md"
EVIDENCE_PATH = ROOT / "docs/track2/fourth-mode-cap-evidence.json"
EXPECTED_TOTAL = 16860

# SECURITY: fixed, anchored patterns with no nested quantifiers (no ReDoS, CWE-1333).
MD_ENTRY = re.compile(r"^\d+\.\s+\[( |x)\]\s+\*\*`CAP-(\d+)`\s+—", re.M)
TXT_ENTRY = re.compile(r"^\d+\.\s+\[( |x)\]\s+CAP-(\d+)\s+—", re.M)
# A run folder name as scripts/history_test.py writes it (no path separators).
RUN_NAME = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{6}Z_[A-Za-z0-9._-]{1,80}$")


def entries(pattern: re.Pattern, text: str, label: str):
    """Returns ({id: ticked}, error) for one edition; every id must appear once."""
    seen = {}
    for mark, num in pattern.findall(text):
        cap = int(num)
        if cap in seen:
            return None, f"{label}: CAP-{cap:03d} is listed twice"
        seen[cap] = mark == "x"
    expected = set(range(1, EXPECTED_TOTAL + 1))
    if set(seen) != expected:
        missing = sorted(expected - set(seen))[:10]
        return None, f"{label}: {len(expected - set(seen))} ids missing (sample {missing})"
    return seen, None


def load_evidence():
    """Returns ({id: run folder}, error). A missing file means no evidence."""
    if not EVIDENCE_PATH.is_file():
        return {}, None
    try:
        data = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"evidence file is not valid JSON: {exc}"
    runs = data.get("evidence", {}) if isinstance(data, dict) else None
    if not isinstance(runs, dict):
        return None, "evidence file must be an object with an 'evidence' map"
    out = {}
    for key, run in runs.items():
        m = re.fullmatch(r"CAP-(\d{3,5})", str(key))
        # SECURITY: the run name is matched against a strict pattern before it
        # is joined to a path, so it cannot point outside HistoryTest/runs (CWE-22).
        if not m or not isinstance(run, str) or not RUN_NAME.fullmatch(run):
            return None, f"evidence entry {key!r} is malformed"
        if not (ROOT / "HistoryTest" / "runs" / run / "RUN.md").is_file():
            return None, f"evidence for {key} names a run folder that does not exist: {run}"
        out[int(m.group(1))] = run
    return out, None


def main() -> int:
    md, err = entries(MD_ENTRY, MD_PATH.read_text(encoding="utf-8"), "md")
    if err:
        print(f"FAIL: {err}")
        return 1
    txt, err = entries(TXT_ENTRY, TXT_PATH.read_text(encoding="utf-8"), "txt")
    if err:
        print(f"FAIL: {err}")
        return 1
    differ = sorted(c for c in md if md[c] != txt[c])
    if differ:
        print(f"FAIL: .md and .txt disagree on {len(differ)} ticks (sample {differ[:10]})")
        return 1
    evidence, err = load_evidence()
    if err:
        print(f"FAIL: {err}")
        return 1
    unbacked = sorted(c for c, ticked in md.items() if ticked and c not in evidence)
    if unbacked:
        print(
            f"FAIL: {len(unbacked)} capabilities are ticked without an archived run "
            f"(sample {['CAP-%03d' % c for c in unbacked[:10]]}); add the run to "
            f"{EVIDENCE_PATH.relative_to(ROOT)} or untick them"
        )
        return 1
    if "16,860 / 16,860" in CHECKLIST_PATH.read_text(encoding="utf-8"):
        print("FAIL: the implementation checklist claims 16,860 / 16,860 again")
        return 1
    ticked = sum(md.values())
    print(
        f"PASS: {EXPECTED_TOTAL} capabilities listed in .md and .txt; {ticked} ticked, "
        f"each backed by an archived HistoryTest run."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
