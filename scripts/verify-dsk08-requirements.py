#!/usr/bin/env python3
"""Contract check for the `UNX-DSK-08` desktop requirements (`DR-48`..`DR-52`).

The requirements live on page 07 of the universal `.nxm` plan
(`docs/roadmap/universal-nxm/07-nexus-parity-map.md`, section 5) and are
handed over with a contract test per requirement group. This script is the
runnable half of that handover: it pins the requirement rows to their
done-when wording, cross-checks the approval-gated actions the desktop core
already enforces today (so the requirements never claim more than the code
does), and refuses the doc drift that would make the handover stale.

Run: `python3 scripts/verify-dsk08-requirements.py` (exit 0 = contract holds).
Stdlib only.
"""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE07 = ROOT / "docs/roadmap/universal-nxm/07-nexus-parity-map.md"
PAGE09 = ROOT / "docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md"
DESCRIBE = ROOT / "claude-rust/core/src/describe.rs"
APPROVALS = ROOT / "claude-rust/core/src/approvals.rs"

# The six action groups `UNX-DSK-08` names, as they must appear in `DR-48`.
DSK08_ACTIONS = [
    "a model download",
    "a conversion",
    "a backend install",
    "a capability probe",
    "a microphone recording",
    "exposure of the local API beyond loopback",
]


def parse_page07_rows():
    """DR id -> (requirement, section, from-rows, phase) for section 5 rows."""
    text = PAGE07.read_text(encoding="utf-8")
    section = text.split("## 5. Desktop requirements", 1)[1].split("## 6.", 1)[0]
    rows = {}
    for line in section.splitlines():
        m = re.match(r"^\| `(DR-\d\d)` \|", line)
        if not m:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 5:
            raise AssertionError(f"{m.group(1)} row has {len(cells)} cells, expected 5: {line[:120]}")
        rows[m.group(1)] = cells[1:]
    return rows


def describe_actions():
    """Bridge action ids that already construct an ApprovalRequest today."""
    text = DESCRIBE.read_text(encoding="utf-8")
    return set(re.findall(r'"([a-z]+\.[a-zA-Z]+)"', text))


class TestDsk08Requirements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = parse_page07_rows()

    def test_new_rows_exist_with_five_cells(self):
        for dr in ("DR-48", "DR-49", "DR-50", "DR-51", "DR-52"):
            self.assertIn(dr, self.rows, f"{dr} missing from page 07 section 5")
            requirement, section, from_rows, phase = self.rows[dr]
            self.assertTrue(requirement, f"{dr} has an empty requirement")
            self.assertTrue(section, f"{dr} has no section")
            self.assertTrue(from_rows, f"{dr} cites no parity rows")
            self.assertTrue(phase, f"{dr} names no phase")

    def test_dr48_names_all_six_approval_actions(self):
        requirement = self.rows["DR-48"][0]
        for action in DSK08_ACTIONS:
            self.assertIn(action, requirement, f"DR-48 omits the approval action: {action}")
        # Honesty properties of the approval flow are part of the contract.
        for phrase in ("allow-once", "audit log", "timeout"):
            self.assertIn(phrase, requirement, f"DR-48 omits: {phrase}")

    def test_dr49_storage_view_contract(self):
        requirement = self.rows["DR-49"][0]
        for phrase in ("per store", "linked versus packed", "warn"):
            self.assertIn(phrase, requirement, f"DR-49 omits: {phrase}")

    def test_dr50_link_handler_is_opt_in_and_read_only_first(self):
        requirement = self.rows["DR-50"][0]
        self.assertIn("optional", requirement, "the link handler must be optional")
        self.assertIn("read-only before anything runs", requirement)
        self.assertIn("off in Settings", requirement, "the handler starts disabled")

    def test_dr51_first_run_check_is_read_only(self):
        requirement = self.rows["DR-51"][0]
        self.assertIn("read-only", requirement)
        self.assertIn("never a benchmark without consent", requirement)
        for what in ("RAM", "VRAM", "CPU", "disk"):
            self.assertIn(what, requirement, f"DR-51 omits the machine fact: {what}")

    def test_dr52_contract_test_per_group(self):
        requirement = self.rows["DR-52"][0]
        for group in ("approvals", "storage", "link handler", "first-run"):
            self.assertIn(group, requirement, f"DR-52 omits a contract test for: {group}")
        # The approvals contract names one test per gated action.
        self.assertIn("one test per gated action", requirement)

    def test_requirements_never_claim_implementation(self):
        """The rows state requirements; they must not pretend the desktop
        already implements them (`UNX-QA-02` honesty rule for docs)."""
        for dr in ("DR-48", "DR-49", "DR-50", "DR-51", "DR-52"):
            text = self.rows[dr][0].lower()
            for banned in ("already implements", "is implemented", "shipped", "works today"):
                self.assertNotIn(banned, text, f"{dr} claims implementation ({banned})")

    def test_actions_already_gated_in_the_desktop_core(self):
        """Cross-check the code: the actions gated today must include the
        download and the backend-install check, so the requirements' first
        implementations have a base to build on."""
        gated = describe_actions()
        self.assertIn("models.pull", gated, "model downloads must already be gated")
        self.assertIn("setup.checkProgram", gated, "backend-install checks must already be gated")
        self.assertIn("proxy.toolsExecute", gated, "tool execution must already be gated")
        self.assertIn("config.set", gated, "exposure settings must already be gated")

    def test_approvals_inbox_surface_exists(self):
        """`DR-48` names the approvals inbox; the core has it (`UNX-DSK-09`)."""
        text = APPROVALS.read_text(encoding="utf-8")
        self.assertIn("pub fn pending", text)
        self.assertIn("pub fn decline", text)
        self.assertIn("pub struct PendingApproval", text)

    def test_page09_row_is_marked_source_done(self):
        text = PAGE09.read_text(encoding="utf-8")
        row = next(line for line in text.splitlines() if "`UNX-DSK-08`" in line and line.startswith("| `UNX-DSK-08`"))
        self.assertIn("Source done on 2026-11-26", row, "the DSK-08 row must carry its source-done marker")
        self.assertIn("verify-dsk08-requirements.py", row, "the row must name the runnable contract check")

    def test_preamble_hands_over_with_the_task(self):
        text = PAGE07.read_text(encoding="utf-8")
        self.assertIn("`UNX-DSK-01` to `UNX-DSK-09`", text)
        self.assertIn("verify-dsk08-requirements.py", text)


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestDsk08Requirements)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
