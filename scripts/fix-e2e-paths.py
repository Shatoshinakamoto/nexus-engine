#!/usr/bin/env python3
"""
One-shot fixer for hard-coded paths in tests/e2e/harness.py.

Run from the repository root:

    python3 scripts/fix-e2e-paths.py

This replaces the antigravity-specific absolute paths with dynamic detection
so the E2E suite can run on any machine / CI.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
HARNESS = REPO_ROOT / "tests" / "e2e" / "harness.py"

OLD_REPO = 'REPO_ROOT = Path("/home/antigravity/Shatoshinakamoto/nexus-engine")'
OLD_SCRATCH = 'SCRATCH_BASE = Path("/home/antigravity/.gemini/jetski/scratch/e2e_runs")'

NEW_REPO = "REPO_ROOT = Path(__file__).resolve().parents[2]"
NEW_SCRATCH = (
    'SCRATCH_BASE = Path(os.environ.get("NEXUS_E2E_SCRATCH", '
    'str(REPO_ROOT / "scratch" / "e2e_runs")))'
)


def main() -> int:
    if not HARNESS.is_file():
        print(f"ERROR: {HARNESS} not found", file=sys.stderr)
        return 1

    text = HARNESS.read_text(encoding="utf-8")

    if OLD_REPO not in text and "Path(__file__).resolve().parents[2]" in text:
        print("Harness already appears to use dynamic REPO_ROOT. Nothing to do.")
        return 0

    if OLD_REPO not in text:
        print("WARNING: expected old REPO_ROOT line not found. Manual inspection required.")
        return 1

    # Ensure 'os' is imported (it already is in the original file)
    if "import os" not in text:
        text = text.replace("import math\n", "import math\nimport os\n", 1)

    text = text.replace(OLD_REPO, NEW_REPO, 1)
    text = text.replace(OLD_SCRATCH, NEW_SCRATCH, 1)

    # Soften the docstring absolute path reference
    text = text.replace(
        "/home/antigravity/.gemini/jetski/scratch/e2e_runs/",
        "the configured SCRATCH_BASE directory",
    )

    HARNESS.write_text(text, encoding="utf-8")
    print(f"Updated {HARNESS}")
    print("  REPO_ROOT and SCRATCH_BASE are now dynamic.")
    print("  Re-run: python3 tests/e2e/run_e2e.py --validate-suite")
    return 0


if __name__ == "__main__":
    sys.exit(main())
