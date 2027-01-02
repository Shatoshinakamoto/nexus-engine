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
#            5. The mark of every id is the one its evidence and its reach allow (owner decision
#               2026-12-26): `[x]` evidence and reached by a shipped program
#               (docs/track2/fourth-mode-cap-reach.json), `[~]` evidence but reached by tests
#               only or in part, `[ ]` no evidence.
#            6. The totals that the checklist, README.md, docs/README.md and the feature page
#               quote are the counted ones.
# Inputs:  the three documents above and the evidence JSON (all repository
#          files; no network, no user input).
# Rule 5 is imported from scripts/fourth_mode_cap_evidence.py, so both scripts judge alike.
# Outputs: PASS/FAIL line on stdout; exit 0 on pass, 1 on failure.
# Dependencies: Python 3 standard library only.
# =============================================================================

from pathlib import Path
import importlib.util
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
MD_ENTRY = re.compile(r"^\d+\.\s+\[( |x|~)\]\s+\*\*`CAP-(\d+)`\s+—", re.M)
TXT_ENTRY = re.compile(r"^\d+\.\s+\[( |x|~)\]\s+CAP-(\d+)\s+—", re.M)
# A run folder name as scripts/history_test.py writes it (no path separators).
RUN_NAME = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{6}Z_[A-Za-z0-9._-]{1,80}$")


def entries(pattern: re.Pattern, text: str, label: str):
    """Returns ({id: mark}, error) for one edition; every id must appear once."""
    seen = {}
    for mark, num in pattern.findall(text):
        cap = int(num)
        if cap in seen:
            return None, f"{label}: CAP-{cap:03d} is listed twice"
        seen[cap] = mark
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


def evidence_script():
    """Loads the neighbour script that owns the rule for marks (fixed path, repository file)."""
    spec = importlib.util.spec_from_file_location(
        "fourth_mode_cap_evidence", ROOT / "scripts/fourth_mode_cap_evidence.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def quoted_totals(done: int, partial: int):
    """Returns the files whose quoted totals differ from the counted ones."""
    want = f"{done:,} done, {partial:,} partial, {EXPECTED_TOTAL - done - partial:,} open of {EXPECTED_TOTAL:,}"
    pages = (
        "README.md",
        "docs/README.md",
        "docs/features/fourth-mode-verification.md",
        "docs/track2/FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md",
    )
    return want, [p for p in pages if want not in (ROOT / p).read_text(encoding="utf-8")]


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
        print(f"FAIL: .md and .txt disagree on {len(differ)} marks (sample {differ[:10]})")
        return 1
    evidence, err = load_evidence()
    if err:
        print(f"FAIL: {err}")
        return 1
    unbacked = sorted(c for c, m in md.items() if m != " " and c not in evidence)
    if unbacked:
        print(
            f"FAIL: {len(unbacked)} capabilities are marked without an archived run "
            f"(sample {['CAP-%03d' % c for c in unbacked[:10]]}); add the run to "
            f"{EVIDENCE_PATH.relative_to(ROOT)} or clear the mark"
        )
        return 1
    if "16,860 / 16,860" in CHECKLIST_PATH.read_text(encoding="utf-8"):
        print("FAIL: the implementation checklist claims 16,860 / 16,860 again")
        return 1
    rules = evidence_script()
    try:
        reached, partly = rules.load_reach()
    except (OSError, ValueError, KeyError, AttributeError) as exc:
        print(f"FAIL: {exc}")
        return 1
    ids = set(evidence)
    if partly - ids:
        print(f"FAIL: partly reached without evidence: {sorted(partly - ids)[:10]}")
        return 1
    wrong = sorted(c for c, m in md.items() if m != rules.mark(c, ids, reached))
    if wrong:
        print(
            f"FAIL: {len(wrong)} marks do not fit the evidence and reach files (sample {wrong[:10]}); "
            f"run scripts/fourth_mode_cap_evidence.py --marks"
        )
        return 1
    done, partial = len(ids & reached), len(ids - reached)
    want, stale = quoted_totals(done, partial)
    if stale:
        print(f"FAIL: these pages do not say \"{want}\": {', '.join(stale)}")
        return 1
    print(
        f"PASS: {EXPECTED_TOTAL} capabilities listed in .md and .txt: {want}; done and partial "
        f"are each backed by an archived HistoryTest run."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
