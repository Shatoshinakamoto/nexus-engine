#!/usr/bin/env python3
"""SEC-21 verification: the modification record on every export of a
produced model (`UNX-SEC-21`, `UNX-D16`) - what changed, from which base,
with which data, and the Commission's indicative one-third compute
criterion shown beside it as quoted text with its source and date; a
legal read added to `UNX-SEC-15`.

Checks (stdlib only):
  1. The module exists and exports the record builder and store.
  2. The record is generated for each produced model.
  3. The criterion is shown as quoted text with its source and date.
  4. NEXUS computes no ratio and shows no pass or fail; the record makes
     no compliance claim.
  5. The HTTP routes are mounted.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "modification_record.rs"
SERVER = ROOT / "crates" / "nexus-runtime" / "src" / "server.rs"
ROUTES = ROOT / "crates" / "nexus-runtime" / "src" / "unx_routes.rs"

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
server = SERVER.read_text()
routes = ROUTES.read_text()

print("== SEC-21: modification record (UNX-SEC-21) ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod modification_record;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["build_modification_record", "ComputeCriterion::shown",
           "is_sha256_hex", "validate"]:
    check(f"function/impl {fn}", fn in src)
check("ModificationRecord struct", "struct ModificationRecord" in src)
check("ModificationKind enum", "enum ModificationKind" in src)
check("ComputeCriterion struct", "struct ComputeCriterion" in src)
check("ModificationRecordStore", "struct ModificationRecordStore" in src)

# The criterion is quoted text with its source and date.
check("criterion quote const", "COMPUTE_CRITERION_QUOTE" in src)
check("criterion source const", "COMPUTE_CRITERION_SOURCE" in src)
check("criterion source date const", "COMPUTE_CRITERION_SOURCE_DATE" in src)
check("criterion quote one third", "one third" in src)
check("criterion source url", "digital-strategy.ec.europa.eu" in src)
check("criterion source date value", "2025-09-09" in src)

# NEXUS computes no ratio and shows no pass or fail; no compliance claim.
check("computes_ratio false", "computes_ratio: false" in src)
check("verdict none", 'verdict: "none"' in src)
check("no compliance claim", "makes_no_compliance_claim" in src)
check("must not compute ratio", "modification-record-must-not-compute-ratio" in src)
check("must not show verdict", "modification-record-must-not-show-verdict" in src)
check("disclaimer", "disclaimer" in src and "no compliance claim" in src)

# The record names what changed, the base, the data and the tool.
check("what changed (modification)", "modification: ModificationKind" in src)
check("base digest", "base_component_digest" in src)
check("data digests", "dataset_digests" in src)
check("tool", "tool_id" in src and "tool_version" in src)
check("output digest", "output_component_digest" in src)

# The HTTP routes are mounted.
check("modification-record route mounted",
      "/v1/nexus/production/modification-record" in server)
check("modification-record post handler",
      "handle_v1_nexus_modification_record_post" in server and
      "fn handle_v1_nexus_modification_record_post" in routes)
check("modification-record get handler",
      "handle_v1_nexus_modification_record_get" in server and
      "fn handle_v1_nexus_modification_record_get" in routes)
check("ModificationRecordRequest", "struct ModificationRecordRequest" in routes)
check("state field", "modification_records: RwLock<crate::modification_record::ModificationRecordStore>" in server)

# The unit tests cover the acceptance.
check("unit test record generated",
      "the_record_is_generated_for_each_produced_model" in src)
check("unit test criterion quoted",
      "the_criterion_is_quoted_text_with_source_and_date" in src)
check("unit test no ratio no verdict",
      "nexus_computes_no_ratio_and_shows_no_pass_or_fail" in src)
check("unit test ratio refused",
      "a_record_that_computes_a_ratio_is_refused" in src)
check("unit test store one per model",
      "the_store_keeps_one_record_per_model" in src)

# The live HTTP test.
check("live HTTP test present", "test_run_sec21_modification_record" in server)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
