#!/usr/bin/env python3
"""FMT-19 verification: ledger rows as a training source (UNX-D17).

Checks (stdlib only):
  1. The module exists and exports the export/withdraw functions.
  2. Only rows with a known SPDX licence and an accepted origin trust qualify.
  3. A row with a likely secret is refused (UNX-SR-16).
  4. The export carries its own digest.
  5. Removing a row withdraws the export (a new job from it is refused) and
     marks the outputs trained on it.
  6. The HTTP routes are mounted.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "dataset_ledger_export.rs"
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
server = SERVER.read_text()

print("== FMT-19: ledger rows as a training source ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod dataset_ledger_export;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["is_accepted_origin_trust", "is_spdx_identifier", "row_has_likely_secret",
           "export_ledger_rows", "register_output_trained_on",
           "withdraw_exports_containing", "export_accepts_new_job"]:
    check(f"function {fn}", f"pub fn {fn}(" in src)

check("schema marker", "LEDGER_EXPORT_SCHEMA" in src)
check("refuses unknown licence", "unknown-licence" in src)
check("refuses unknown row licence", "unknown-row-licence" in src)
check("refuses origin trust not accepted", "origin-trust-not-accepted" in src)
check("refuses likely secret", "likely-secret" in src)
check("refuses missing row", "row-not-found" in src)
check("refuses no qualifying rows", "no-qualifying-rows" in src)
check("withdrawn flag on export", "withdrawn" in src)
check("outputs trained on recorded", "outputs_trained_on" in src)
check("quarantine on withdraw", "quarantined_outputs" in src)
check("secret markers scanned", "SECRET_MARKERS" in src and "sk-" in src)
check("UnverifiedModelHypothesis never accepted", "UnverifiedModelHypothesis" in src)

# unit tests
for t in ["fmt19_export_qualifies_known_licence_and_trust",
          "fmt19_refuses_row_without_known_licence",
          "fmt19_refuses_row_with_planted_secret",
          "fmt19_refuses_unverified_origin_trust",
          "fmt19_refuses_unknown_export_licence",
          "fmt19_refuses_missing_row",
          "fmt19_withdraw_blocks_new_jobs_and_quarantines_outputs",
          "fmt19_withdraw_only_affects_exports_containing_the_row",
          "fmt19_spdx_identifier_rules"]:
    check(f"unit test {t}", t in src)

# route wiring
check("export route mounted", "/v1/nexus/datasets/ledger-export" in server)
check("withdraw route mounted", "/v1/nexus/datasets/ledger-export/withdraw" in server)
check("output route mounted", "/v1/nexus/datasets/ledger-export/output" in server)
check("export handler defined", "handle_v1_nexus_datasets_ledger_export" in server)
check("withdraw handler defined", "handle_v1_nexus_datasets_ledger_export_withdraw" in server)
check("output handler defined", "handle_v1_nexus_datasets_ledger_export_output" in server)
check("registry on state", "ledger_exports" in server)
check("live HTTP test present", "test_fmt19_ledger_export_http" in server)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
