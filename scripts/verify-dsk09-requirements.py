#!/usr/bin/env python3
"""Contract check for the `UNX-DSK-09` desktop requirements (`DR-41`..`DR-47`).

The requirements live on page 07 of the universal `.nxm` plan
(`docs/roadmap/universal-nxm/07-nexus-parity-map.md`, section 5) and are
handed over with a contract test per requirement group. This script is the
runnable half of that handover: it pins the requirement rows to their
done-when wording, cross-checks the production routes and gates the
desktop wraps (so the requirements never claim more than the code does),
and refuses the doc drift that would make the handover stale.

Run: `python3 scripts/verify-dsk09-requirements.py` (exit 0 = contract holds).
Stdlib only.
"""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE07 = ROOT / "docs/roadmap/universal-nxm/07-nexus-parity-map.md"
PAGE09 = ROOT / "docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md"
ROUTES = ROOT / "crates/nexus-runtime/src/production_routes.rs"
SERVER = ROOT / "crates/nexus-runtime/src/server.rs"
PRODUCTION_JOB = ROOT / "crates/nexus-runtime/src/production_job.rs"
PRODUCTION = ROOT / "crates/nexus-runtime/src/production.rs"

# The seven `UNX-DSK-09` requirement ids.
DSK09_DRS = ("DR-41", "DR-42", "DR-43", "DR-44", "DR-45", "DR-46", "DR-47")

# Key phrases each `DR` row must carry (its done-when wording).
DR_PHRASES = {
    "DR-41": ["fine-tune wizard", "base model", "dataset", "method", "preset",
              "time, memory and disk estimate", "tool"],
    "DR-42": ["dataset library", "licence", "size", "row count", "consent state",
              "production runs", "chosen and rejected pairs"],
    "DR-43": ["consent", "speech", "identifiable people", "quality check",
              "revoking consent", "quarantined"],
    "DR-44": ["merge editor", "parents", "method", "weights", "base",
              "licence result"],
    "DR-45": ["calibrate on my data", "calibration set", "fidelity report"],
    "DR-46": ["production record", "base", "data", "recipe", "tool", "consent",
              "comparison", "evaluation report", "produced here, not verified"],
    "DR-47": ["production jobs", "activity", "progress", "resource use",
              "disk, memory, GPU, temperature", "sample previews", "stop and resume"],
}

# The production routes the desktop wraps, per requirement.
DR_ROUTES = {
    "DR-41": ["/v1/nexus/jobs/production", "/v1/nexus/jobs/text-adapter"],
    "DR-42": ["/v1/nexus/datasets/ledger", "/v1/nexus/production/datasets/import"],
    "DR-43": ["/v1/nexus/jobs/voice-finetune"],
    "DR-44": ["/v1/nexus/jobs/merge"],
    "DR-45": ["/v1/nexus/jobs/quant-convert"],
    "DR-46": ["/v1/nexus/production/records"],
    "DR-47": ["/v1/nexus/jobs", "/v1/nexus/jobs/job_1", "/v1/nexus/jobs/events",
              "/v1/nexus/jobs/job_1/cancel", "/v1/nexus/jobs/job_1/limits/check"],
}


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


class TestDsk09Requirements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = parse_page07_rows()
        cls.routes_text = ROUTES.read_text(encoding="utf-8")
        cls.server_text = SERVER.read_text(encoding="utf-8")
        cls.job_text = PRODUCTION_JOB.read_text(encoding="utf-8")
        cls.production_text = PRODUCTION.read_text(encoding="utf-8")

    def test_new_rows_exist_with_five_cells(self):
        for dr in DSK09_DRS:
            self.assertIn(dr, self.rows, f"{dr} missing from page 07 section 5")
            requirement, section, from_rows, phase = self.rows[dr]
            self.assertTrue(requirement, f"{dr} has an empty requirement")
            self.assertTrue(section, f"{dr} has no section")
            self.assertTrue(from_rows, f"{dr} cites no parity rows")
            self.assertTrue(phase, f"{dr} names no phase")

    def test_each_dr_carries_its_done_when_wording(self):
        for dr in DSK09_DRS:
            requirement = self.rows[dr][0].lower()
            for phrase in DR_PHRASES[dr]:
                self.assertIn(phrase.lower(), requirement, f"{dr} omits the phrase: {phrase}")

    def test_each_dr_backs_onto_a_mounted_route(self):
        """The desktop wraps real, mounted production routes."""
        for dr in DSK09_DRS:
            for route in DR_ROUTES[dr]:
                self.assertIn(
                    route, self.server_text,
                    f"{dr} wraps {route} but it is not mounted in server.rs",
                )

    def test_the_core_routes_are_documented(self):
        """The seven core production routes are in the route table
        (`UNX-API-16`)."""
        for route in ("/v1/nexus/jobs/production", "/v1/nexus/jobs/:job_id",
                      "/v1/nexus/jobs/events", "/v1/nexus/jobs/:job_id/cancel",
                      "/v1/nexus/jobs", "/v1/nexus/production/records",
                      "/v1/nexus/datasets/ledger"):
            self.assertIn(route, self.routes_text, f"{route} not in the route table")

    def test_the_wrapped_routes_are_management_guarded(self):
        """Every route the desktop wraps falls under a management guard
        family (`UNX-API-06` / `UNX-API-16`)."""
        guard_prefixes = (
            "/v1/nexus/jobs/", "/v1/nexus/production/", "/v1/nexus/datasets/",
        )
        guard_exact = ("/v1/nexus/jobs",)
        for dr in DSK09_DRS:
            for route in DR_ROUTES[dr]:
                self.assertTrue(
                    any(route.startswith(f) for f in guard_prefixes)
                    or route in guard_exact,
                    f"{dr} wraps {route} which is outside the management families",
                )
                for family in guard_prefixes:
                    if route.startswith(family):
                        self.assertIn(family, self.server_text,
                                      f"{family} guard family missing from server.rs")
                        break
                else:
                    if route in guard_exact:
                        self.assertIn(route, self.server_text,
                                      f"{route} exact guard missing from server.rs")

    def test_the_production_job_consent_gate_exists(self):
        """`DR-43`'s consent step backs onto the production confirmation gate."""
        self.assertIn("confirmation-required", self.job_text)
        self.assertIn("confirmed", self.job_text)

    def test_the_production_record_exists(self):
        """`DR-46`'s production record backs onto `ProductionRecordV1`."""
        self.assertIn("ProductionRecordV1", self.production_text)
        self.assertIn("parents", self.production_text)

    def test_requirements_never_claim_implementation(self):
        """The rows state requirements; they must not pretend the desktop
        already implements them (`UNX-QA-02` honesty rule for docs)."""
        for dr in DSK09_DRS:
            text = self.rows[dr][0].lower()
            for banned in ("already implements", "is implemented", "shipped", "works today"):
                self.assertNotIn(banned, text, f"{dr} claims implementation ({banned})")

    def test_page09_row_is_marked_source_done(self):
        text = PAGE09.read_text(encoding="utf-8")
        row = next(line for line in text.splitlines() if "`UNX-DSK-09`" in line and line.startswith("| `UNX-DSK-09`"))
        self.assertIn("Source done on 2026-11-28", row, "the DSK-09 row must carry its source-done marker")
        self.assertIn("verify-dsk09-requirements.py", row, "the row must name the runnable contract check")

    def test_preamble_hands_over_with_the_task(self):
        text = PAGE07.read_text(encoding="utf-8")
        self.assertIn("`UNX-DSK-01` to `UNX-DSK-09`", text)
        self.assertIn("verify-dsk09-requirements.py", text)


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestDsk09Requirements)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
