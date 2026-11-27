#!/usr/bin/env python3
"""Contract check for the `UNX-DSK-03` desktop requirements (`DR-13`..`DR-17`,
`DR-34`..`DR-37`).

The requirements are handed over into the desktop redesign plan
(`docs/architecture/claude-desktop-redesign-plan.md`, section 11.5). This
script is the runnable half of that handover: it pins the nine requirement
rows to their decisions, cross-checks that every cited runtime route actually
exists in the runtime's router (`server.rs`), and refuses the doc drift that
would make the handover stale (a row losing its honesty note, a "Planned"
badge silently dropped, a route renamed).

Run: `python3 scripts/verify-dsk03-requirements.py` (exit 0 = contract holds).
Stdlib only.
"""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLAN = ROOT / "docs/architecture/claude-desktop-redesign-plan.md"
PAGE07 = ROOT / "docs/roadmap/universal-nxm/07-nexus-parity-map.md"
PAGE09 = ROOT / "docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md"
SERVER = ROOT / "crates/nexus-runtime/src/server.rs"

DSK03_ROWS = ["DR-13", "DR-14", "DR-15", "DR-16", "DR-17", "DR-34", "DR-35", "DR-36", "DR-37"]

# Route every DR row cites; each must exist in the runtime router.
CITED_ROUTES = [
    "/v1/nexus/backends",        # DR-13: catalog + embedded health (UNX-API-04)
    "/v1/nexus/backends/installed",  # DR-13: installed registry (UNX-RUN-23)
    "/v1/nexus/isolation",       # DR-13: isolation profiles (UNX-RUN-03)
    "/v1/nexus/helpers",         # DR-13: helper processes (UNX-RUN-24)
    "/v1/nexus/router/state",    # DR-14: router bookkeeping (UNX-RUN-04)
    "/v1/nexus/router/plan",     # DR-14: eviction plan (UNX-RUN-04)
    "/v1/nexus/media/upload",    # DR-15/DR-35: streamed upload (UNX-API-14)
    "/v1/embeddings",            # DR-16: embeddings (UNX-API-05)
    "/v1/rerank",                # DR-16: rerank (UNX-API-05)
    "/nexus/models/stores",      # DR-16: store scan (UNX-FMT-05)
    "/v1/nexus/adapters/validate",  # DR-34: adapter fit (UNX-RUN-15)
    "/nexus/generation/schema",  # DR-37: schema route (UNX-API-13)
    "/v1/nexus/api/surface",     # DR-37: declared surface (UNX-API-14)
    "/v1/nexus/offline",         # DR-17: the policy posture read
]

# The rows accepted only in part must keep their honesty line.
PART_ROWS = {
    "DR-14": "planned",
    "DR-16": "UNX-RUN-14",
    "DR-34": "UNX-RUN-15",
    "DR-35": "UNX-RUN-14",
    "DR-36": "UNX-RUN-16",
}


def parse_section(text: str) -> str:
    marker = "### 11.5 Backends, loaded components, chat media, retrieval, exposure, adapters and the API playground"
    if marker not in text:
        raise AssertionError("section 11.5 is missing from the redesign plan")
    after = text[text.index(marker):]
    # The section ends at the next heading (11.6 exists since UNX-DSK-04,
    # 11.7 since UNX-DSK-05, 11.8 since UNX-DSK-06).
    return re.split(r"\n### 11\.6|\n### 11\.7|\n### 11\.8|\n## 12\.", after, 1)[0]


def parse_rows(section: str):
    rows = {}
    for line in section.splitlines():
        m = re.match(r"^\| `(DR-\d+)` \|", line)
        if not m:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 5:
            raise AssertionError(f"{m.group(1)} row has {len(cells)} cells, expected 5 (a literal '|' inside a cell?)")
        rows[m.group(1)] = cells
    return rows


class Dsk03Handover(unittest.TestCase):
    def setUp(self):
        self.plan = PLAN.read_text(encoding="utf-8")
        self.section = parse_section(self.plan)
        self.rows = parse_rows(self.section)

    def test_all_nine_rows_are_handed_over(self):
        for dr in DSK03_ROWS:
            self.assertIn(dr, self.rows, f"{dr} missing from section 11.5")

    def test_page07_requirement_text_is_not_drifted(self):
        page07 = PAGE07.read_text(encoding="utf-8")
        for dr in DSK03_ROWS:
            m = re.search(rf"^\| `{dr}` \| ([^|]+) \|", page07, re.M)
            self.assertIsNotNone(m, f"{dr} must stay on page 07 section 5")
            self.assertIn(dr, self.rows, f"{dr} missing from the handover table")
            handover_req = self.rows[dr][1]
            page07_req = m.group(1).strip()
            # The handover requirement cell starts with the page-07 wording.
            self.assertTrue(
                page07_req.split(":")[0].lower() in handover_req.lower()
                or handover_req.lower().startswith(page07_req.split(",")[0].split(":")[0].lower()[:24]),
                f"{dr}: the handover wording drifted from page 07 ('{page07_req[:60]}')",
            )

    def test_every_row_cites_a_route_that_exists_in_the_router(self):
        server = SERVER.read_text(encoding="utf-8")
        for dr, cells in self.rows.items():
            cited = [r for r in CITED_ROUTES if r in cells[3]]
            self.assertTrue(cited, f"{dr} names no runtime route in 'where and how'")
            for route in cited:
                self.assertIn(f'"{route}"', server, f"{dr} cites {route}, which is not mounted")

    def test_part_rows_keep_their_honesty(self):
        for dr, needle in PART_ROWS.items():
            cells = self.rows.get(dr)
            self.assertIsNotNone(cells, dr)
            self.assertIn("Accepted in part", cells[2], f"{dr}: decision lost its 'in part'")
            self.assertIn(needle, cells[4], f"{dr}: the waits-on cell lost {needle}")

    def test_full_rows_wait_on_nothing(self):
        for dr in ("DR-13", "DR-17", "DR-37"):
            self.assertIn("Nothing", self.rows[dr][4], f"{dr} should wait on nothing")

    def test_the_rules_and_the_nothing_returned_paragraph_hold(self):
        self.assertIn("never calls a service directly", self.section)
        self.assertIn("untrusted text", self.section)
        flat = " ".join(self.section.split())
        self.assertIn('shows a "Planned" badge or nothing', flat)
        self.assertIn("Nothing is returned.", self.section)
        self.assertIn("no new visual language is introduced", self.section)

    def test_the_later_phase_block_lists_bridge_tests_and_security(self):
        self.assertIn("models.backends.watch", self.section)
        self.assertIn("models.playground.surface", self.section)
        self.assertIn("requires approval", self.section)
        self.assertIn("bridge contract test per method", self.section)
        self.assertIn("Security notes", self.section)
        self.assertIn("CWE-200", self.section)

    def test_page09_row_is_marked_done(self):
        page09 = PAGE09.read_text(encoding="utf-8")
        m = re.search(r"^\| `UNX-DSK-03` \|.*$", page09, re.M)
        self.assertIsNotNone(m, "the UNX-DSK-03 row is missing from page 09")
        row = m.group(0)
        self.assertIn("Done on 2026-11-26", row, "the row must carry the done marker")
        self.assertIn("11.5", row, "the row must cite the handover section")


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=0).result
    passed = result.testsRun - len(result.failures) - len(result.errors)
    print(f"{passed}/{result.testsRun} checks")
    if result.failures or result.errors:
        for t, tb in result.failures + result.errors:
            print(f"FAIL: {t}")
            print(tb.splitlines()[-1])
        sys.exit(1)
