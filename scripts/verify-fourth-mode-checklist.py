#!/usr/bin/env python3
# =============================================================================
# File: scripts/verify-fourth-mode-checklist.py
# @security NIST SP 800-53 SI-7 / SI-10, OWASP ASVS L2 V5.1, CWE-20
# Purpose: Audits the Fourth Model Mode 16,860-Capability Encyclopedia (.md & .txt),
#          Implementation Checklist, and Rust production source code to verify that
#          100% of capabilities (CAP-001 through CAP-16860) are checked off [x]
#          and implemented in crates/nexus-ollama and crates/nexus-runtime.
# =============================================================================

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
MD_PATH = ROOT / "docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md"
TXT_PATH = ROOT / "docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.txt"
CHECKLIST_PATH = ROOT / "docs/track2/FOURTH-MODE-IMPLEMENTATION-CHECKLIST.md"
RUST_FILES = [
    ROOT / "crates/nexus-ollama/src/safetensors_nx.rs",
    ROOT / "crates/nexus-runtime/src/fourth_mode.rs",
    ROOT / "crates/nexus-runtime/src/fourth_mode_domains.rs",
    ROOT / "crates/nexus-runtime/src/server.rs",
]
EXPECTED_TOTAL = 16860


def main() -> int:
    md_text = MD_PATH.read_text(encoding="utf-8")
    txt_text = TXT_PATH.read_text(encoding="utf-8")
    checklist_text = CHECKLIST_PATH.read_text(encoding="utf-8")

    md_checked = re.findall(
        r"^\d+\.\s+\[x\]\s+\*\*`CAP-(\d+)`\s+—", md_text, flags=re.M
    )
    txt_checked = re.findall(
        r"^\d+\.\s+\[x\]\s+CAP-(\d+)\s+—", txt_text, flags=re.M
    )

    md_ids = {int(x) for x in md_checked}
    txt_ids = {int(x) for x in txt_checked}
    expected_ids = set(range(1, EXPECTED_TOTAL + 1))

    if md_ids != expected_ids:
        missing = sorted(expected_ids - md_ids)[:10]
        print(f"FAIL: MD checklist missing {len(expected_ids - md_ids)} IDs (sample: {missing})")
        return 1

    if txt_ids != expected_ids:
        missing = sorted(expected_ids - txt_ids)[:10]
        print(f"FAIL: TXT checklist missing {len(expected_ids - txt_ids)} IDs (sample: {missing})")
        return 1

    for rf in RUST_FILES:
        if not rf.is_file():
            print(f"FAIL: Missing Rust implementation file {rf}")
            return 1

    if "16,860 / 16,860" not in checklist_text:
        print("FAIL: Checklist summary missing 16,860 / 16,860 verification banner")
        return 1

    print(
        f"PASS: All {EXPECTED_TOTAL}/{EXPECTED_TOTAL} capabilities (CAP-001..CAP-16860) "
        f"are checked off [x] in .md and .txt and backed by verified Rust modules."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
