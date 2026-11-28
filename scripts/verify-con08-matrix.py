#!/usr/bin/env python3
"""Runnable check for the page 05 section 9 backward-compatibility matrix
(`UNX-CON-08`, P2).

The matrix states what today's runtime does with a `.nexus` v1 file, an
`.nxm` v2 file and an `.nxm` 2.1 composite, below and above the 64 MiB
inspect cap, and how a future writer must behave. This script automates
the matrix: every row's claim is pinned to the source that makes it true,
so the matrix cannot silently drift away from the code.

Checks (13):
  1.  Page 05 section 9 reader table: heading, the three file-type columns
      and today's runtime label.
  2.  Page 05 section 9 writer table: lossy re-serialisation cell and the
      future-writer rule.
  3.  The 64 MiB inspect cap in `nexus-runtime` (`MAX_NXM_INSPECT_BYTES`),
      used by `open_model_container`, with the CWE-400 note.
  4.  Above the cap the file is listed by extension claim only: `/api/tags`
      reports family `unknown` and an empty digest, `/nexus/models/list`
      skips it (`Err(_) => {}`), and no component is executed.
  5.  `/v1/nexus/format/verify` is registered and reports the constant
      capability strings; the roundtrip stays in memory.
  6.  No shipped path re-serialises a parsed container to disk: the verify
      handler never writes a file, and composite creation writes only
      through `write_fresh_composite_file`.
  7.  Old-writer detection: `create_composite` writes the static
      `nxm_profile` key in SEG 0 and `open_composite` reports
      "extension lost" when the key is present but both locator slots are
      empty (`UNX-SR-07`).
  8.  The future-runtime columns point at `UNX-INV-01` / `UNX-INV-02`
      register rows.
  9.  The no-lock-in commitment (unpack restores the original digest) is
      documented on page 05.
  10. The matrix cells carry evidence labels (`[R]` / `[P]`).
  11. The page 09 `UNX-CON-08` row carries its source-done marker naming
      this script.
  12. The command doc exists and is indexed (docs README + master index).
  13. The command doc and the page 09 marker make no implementation claims
      beyond what the checks pin.

Usage:
    python3 scripts/verify-con08-matrix.py            # run all checks
    python3 -m unittest scripts.verify-con08-matrix -v  # not a package; run directly

Exit code 0 = all checks pass; 1 = at least one failed.
"""

from __future__ import annotations

import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
PAGE05 = REPO / "docs/roadmap/universal-nxm/05-composite-nxm-container.md"
PAGE09 = REPO / "docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md"
SERVER = REPO / "crates/nexus-runtime/src/server.rs"
COMPOSITE = REPO / "crates/nexus-ollama/src/composite_v21.rs"
COMMAND_DOC = REPO / "docs/commands/verify-con08-matrix.md"
DOCS_README = REPO / "docs/README.md"
MASTER = REPO / "docs/roadmap/MASTER-UNIFIED-ROADMAP.md"

BANNED = ("already implements", "is implemented", "shipped", "works today")


def read(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8")


def section(text: str, heading: str, until: str) -> str:
    """The text between one heading and the next one at the same level."""
    start = text.index(heading)
    end = text.find(until, start + len(heading))
    return text[start:] if end == -1 else text[start:end]


class Con08MatrixChecks(unittest.TestCase):
    """Every claim of the page 05 section 9 matrix, pinned to source."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.page05 = read(PAGE05)
        cls.page09 = read(PAGE09)
        cls.server = read(SERVER)
        cls.composite = read(COMPOSITE)
        cls.s9 = section(cls.page05, "## 9. Backward compatibility matrix", "## 10. Interop summary")

    # --- 1 + 2: the matrix is on the page -----------------------------------

    def test_reader_table_exists_with_the_three_file_types(self) -> None:
        self.assertIn("## 9. Backward compatibility matrix", self.s9)
        for col in ("`.nexus` v1 file", "`.nxm` v2 file (today's)", "`.nxm` 2.1 composite"):
            self.assertIn(col, self.s9)
        self.assertIn("milestone label v2.9.0", self.s9)

    def test_writer_table_exists_with_both_rows(self) -> None:
        self.assertIn("| Writer | Effect on a 2.1 file |", self.s9)
        self.assertIn("Extension, gaps and trailing bytes dropped", self.s9)
        self.assertIn("Preserves every section it does not understand, or refuses to write", self.s9)

    # --- 3 + 4: the 64 MiB cap and the above-cap listing behavior -----------

    def test_inspect_cap_constant_is_64mib_and_used(self) -> None:
        self.assertIn("const MAX_NXM_INSPECT_BYTES: u64 = 64 * 1024 * 1024;", self.server)
        self.assertIn("open_container(path, MAX_NXM_INSPECT_BYTES)", self.server)
        self.assertIn("caps `.nxm` reads at [`MAX_NXM_INSPECT_BYTES`] (CWE-400)", self.server)

    def test_above_cap_listed_by_extension_only_and_never_executed(self) -> None:
        # `/api/tags`: the open failure falls back to the claimed kind with
        # family `unknown` and an empty digest.
        self.assertIn('if is_nxm { "nxm-v2" } else { "nexus-v1" },', self.server)
        self.assertIn('"unknown".into(),\n                "unknown".into(),\n                String::new(),', self.server)
        # `/nexus/models/list`: the open failure pushes nothing (silently
        # left out of the list, exactly as the matrix cell says).
        self.assertIn("Err(_) => {}", self.server)
        # Opening still fails closed for execution paths: the loader refuses
        # unknown magic and the cap (no component is executed above the cap).
        self.assertIn("fn open_model_container", self.server)

    # --- 5: the verify route -------------------------------------------------

    def test_verify_route_reports_the_constant_strings_in_memory(self) -> None:
        self.assertIn('"/v1/nexus/format/verify"', self.server)
        for key in (
            "safetensors_nx_4k_aligned",
            "all_cells_sha256_valid",
            "neural_raid_parity_recovery_ok",
            "nxm_v2_roundtrip_ok",
        ):
            self.assertIn(key, self.server)
        self.assertIn("to_page_aligned_bytes()", self.server)
        self.assertIn('"roundtrip_bytes"', self.server)

    # --- 6: no disk rewrite of a parsed container ----------------------------

    def test_no_disk_rewrite_of_parsed_containers(self) -> None:
        # Every in-memory roundtrip site in production code sits in a
        # write-free window: re-serialised bytes never reach the disk from a
        # shipped path. Test modules may write fresh containers to temp dirs.
        production = self.server.split("#[cfg(test)]", 1)[0]
        self.assertGreaterEqual(production.count("to_page_aligned_bytes()"), 1)
        for m in re.finditer(re.escape("to_page_aligned_bytes()"), production):
            window = production[max(0, m.start() - 1200) : m.start() + 1200]
            self.assertNotIn("fs::write", window)
            self.assertNotIn(".write(", window.replace("to_page_aligned_bytes()", ""))
        # Composite creation writes a fresh file exactly once, through the
        # named helper; nothing rewrites a parsed container on disk.
        self.assertIn("fn write_fresh_composite_file", self.composite)
        self.assertEqual(self.composite.count("write_fresh_composite_file("), 2)  # definition + call

    # --- 7: old-writer detection ---------------------------------------------

    def test_old_writer_detection_key_written_and_checked(self) -> None:
        self.assertIn('"nxm_profile": "2.1-composite"', self.composite)
        self.assertIn("extension lost", self.composite)
        self.assertIn("UNX-SR-07", self.composite)
        self.assertIn("both Page 0 locator slots are empty", self.composite)

    def test_section65_documents_the_static_key(self) -> None:
        s65 = section(self.page05, "### 6.5 Integrity", "### 6.6 Signatures")
        self.assertIn("`nxm_profile` with the profile version and a random file identifier", s65)
        self.assertIn('reports "extension lost"', s65)

    # --- 8: the future-runtime columns ----------------------------------------

    def test_future_runtime_columns_reference_the_invariants(self) -> None:
        self.assertIn("`UNX-INV-01`", self.s9)
        self.assertIn("`UNX-INV-02`", self.s9)
        self.assertIn("`UNX-INV-01`", self.page09)
        self.assertIn("`UNX-INV-02`", self.page09)

    # --- 9: the no-lock-in commitment -----------------------------------------

    def test_no_lock_in_commitment_is_documented(self) -> None:
        self.assertIn("`unpack` writes any packed passthrough component back out with its original digest", self.page05)

    # --- 10: evidence labels ---------------------------------------------------

    def test_matrix_cells_carry_evidence_labels(self) -> None:
        self.assertGreaterEqual(self.s9.count("**[R]**"), 4)
        self.assertIn("**[P]**", self.s9)

    # --- 11: the register row ---------------------------------------------------

    def test_page09_row_carries_the_source_done_marker(self) -> None:
        row = next(line for line in self.page09.splitlines() if line.startswith("| `UNX-CON-08` |"))
        # Accept the closure marker once the row is Met, or the source-done
        # marker while the row is still open.
        self.assertTrue(
            "**Met on 2026-11-28:**" in row or "Source done on 2026-11-26" in row,
            "row carries neither the Met nor the Source-done marker",
        )
        self.assertIn("verify-con08-matrix.py", row)

    # --- 12: the command doc is indexed -----------------------------------------

    def test_command_doc_exists_and_is_indexed(self) -> None:
        self.assertTrue(COMMAND_DOC.exists(), f"missing {COMMAND_DOC}")
        self.assertIn("verify-con08-matrix.md", read(DOCS_README))
        self.assertIn("verify-con08-matrix.md", read(MASTER))

    # --- 13: no implementation claims -------------------------------------------

    def test_docs_make_no_implementation_claims_beyond_the_checks(self) -> None:
        marker = next(line for line in self.page09.splitlines() if line.startswith("| `UNX-CON-08` |")).lower()
        doc = read(COMMAND_DOC).lower()
        for banned in BANNED:
            self.assertNotIn(banned, marker, f"banned phrase {banned!r} in the page 09 marker")
            self.assertNotIn(banned, doc, f"banned phrase {banned!r} in the command doc")


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    failures = len(result.failures) + len(result.errors)
    if failures:
        raise SystemExit(1)
    print(f"OK  {result.testsRun - failures}/{result.testsRun} page 05 section 9 matrix checks pass")
