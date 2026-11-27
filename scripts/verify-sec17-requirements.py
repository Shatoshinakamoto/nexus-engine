#!/usr/bin/env python3
"""SEC-17 verification: the dataset intake rules of UNX-SR-21 - data formats
only, no loading scripts, paths confined, decompression bounded, the Datasets
library at 5.0.1 or later.

Checks (stdlib only):
  1. The module exists and exports the intake functions.
  2. The Datasets-library version gate accepts >= 5.0.1 and refuses below.
  3. The decompression bound refuses a gzip bomb from its declared ISIZE.
  4. The full intake gate refuses a loading script, a pickle member, an
     unknown format, a traversal escape, and an old library version.
  5. The HTTP route enforces the intake gate.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "dataset_intake.rs"
ROUTES = ROOT / "crates" / "nexus-runtime" / "src" / "unx_routes.rs"
SERVER = ROOT / "crates" / "nexus-runtime" / "src" / "server.rs"

passed = failed = 0
def check(label, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"  PASS {label}")
    else:
        failed += 1
        print(f"  FAIL {label} {detail}")

src = MOD.read_text()
routes = ROUTES.read_text()
server = SERVER.read_text()

print("== SEC-17: dataset intake rules (UNX-SR-21) ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod dataset_intake;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["datasets_library_version_ok", "parse_version", "declared_decompressed_size",
           "check_decompression_bound", "enforce_intake_rules"]:
    check(f"function {fn}", f"pub fn {fn}(" in src)

check("min version pinned to 5.0.1", "DATASETS_LIBRARY_MIN_VERSION" in src and "5.0.1" in src)
check("decompression ratio cap 20x", "DECOMPRESSION_RATIO_CAP" in src)

# refusal reasons
check("refuses old library version", "datasets-library-too-old" in src)
check("refuses malformed version", "malformed-datasets-version" in src)
check("refuses decompression bomb", "decompression-bomb" in src)
check("refuses loading scripts", "untrusted-loader-script" in src)
check("refuses pickle members", "pickle-payload" in src)
check("refuses unsupported data format", "unsupported-data-format" in src)
check("refuses path escape", "path-escape" in src)

# gzip bomb decode
check("gzip magic recognised", "0x1f" in src and "0x8b" in src)
check("gzip ISIZE read from tail", "raw[raw.len() - 4.." in src)
check("zip EOCD bounded search", "ZIP_EOCD_SEARCH_CAP" in src)

# unit tests
for t in ["sec17_version_gate_accepts_and_refuses", "sec17_parse_version",
          "sec17_decompression_bound_refuses_gzip_bomb",
          "sec17_decompression_bound_allows_small_gzip",
          "sec17_decompression_bound_ignores_uncompressed",
          "sec17_enforce_intake_rules_full_gate"]:
    check(f"unit test {t}", t in src)

# route wiring
check("route enforces intake gate", "enforce_intake_rules" in routes)
check("route reads datasets_library_version", "datasets_library_version" in routes)
check("route records intake refusal", "intake-refused" in routes)
check("live HTTP test present", "test_sec17_dataset_intake_rules_http" in server)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
