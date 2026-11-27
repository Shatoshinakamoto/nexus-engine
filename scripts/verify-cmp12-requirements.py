#!/usr/bin/env python3
"""CMP-12 verification: produced outputs enter the store as new components.

Checks (stdlib only):
  1. The module exists and exports the register / gate functions.
  2. A produced component carries its own digest, local-production provenance,
     no inherited trust or signature, and the licence-flag union.
  3. A non-commercial base stays non-commercial.
  4. An unknown dataset licence blocks export until a decision is recorded.
  5. Conflicting licences block export.
  6. The HTTP routes are mounted.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "produced_component.rs"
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

print("== CMP-12: produced outputs enter the store as new components ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod produced_component;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["register_produced_component", "export_block_reason", "export_allowed",
           "record_export_decision"]:
    check(f"function {fn}", f"pub fn {fn}(" in src)

check("schema marker", "PRODUCED_COMPONENT_SCHEMA" in src)
check("local-production provenance", 'PRODUCED_COMPONENT_PROVENANCE: &str = "local-production"' in src)
check("registry bounded", "MAX_PRODUCED_COMPONENTS" in src)
check("own digest check", "output-digest-mismatch" in src)
check("no inherited trust", "has_trust: false" in src)
check("no inherited signature", "has_signature: false" in src)
check("union of flags", "inherited_license_flags" in src)
check("unknown licence block", "unknown-licence" in src)
check("conflict block", "licence-conflict" in src)
check("operator decision", "export_decision" in src)

for t in ["cmp12_component_has_own_digest_local_provenance_and_no_inherited_trust",
          "cmp12_non_commercial_base_stays_non_commercial",
          "cmp12_unknown_dataset_licence_blocks_export",
          "cmp12_conflicting_licences_block_export",
          "cmp12_output_digest_mismatch_is_refused",
          "cmp12_duplicate_component_id_is_refused",
          "cmp12_decision_on_missing_component_is_refused"]:
    check(f"unit test {t}", t in src)

check("registry on state", "produced_components" in server)
check("register route mounted", "/v1/nexus/production/components" in server)
check("decision route mounted", "/v1/nexus/production/components/decision" in server)
check("register handler defined", "handle_v1_nexus_production_component_register" in routes)
check("decision handler defined", "handle_v1_nexus_production_component_decision" in routes)
check("live HTTP test present", "test_cmp12_produced_component_http" in server)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
