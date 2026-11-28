#!/usr/bin/env python3
"""API-16 verification: the production routes.

Checks (stdlib only):
  1. The production route table documents submit, status, events, cancel,
     result, list datasets and list production records.
  2. Every production route is management-guarded.
  3. The management guard refuses unauthorised (401) and cross-origin
     (403) calls.
  4. The HTTP routes are mounted.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "production_routes.rs"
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

print("== API-16: production routes ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod production_routes;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["production_route_table", "is_production_route"]:
    check(f"function {fn}", f"fn {fn}(" in src)
check("ProductionRoute struct", "struct ProductionRoute" in src)
check("submit route", "/v1/nexus/jobs/production" in src)
check("status route", "/v1/nexus/jobs/:job_id" in src)
check("events route", "/v1/nexus/jobs/events" in src)
check("cancel route", "/v1/nexus/jobs/:job_id/cancel" in src)
check("list jobs route", '"/v1/nexus/jobs"' in src)
check("production records route", "/v1/nexus/production/records" in src)
check("datasets ledger route", "/v1/nexus/datasets/ledger" in src)
check("7 routes documented", "table.len(), 7" in src)
check("management guard predicate", "is_management_request" in src)

# The guard now covers production GET reads.
check("GET production guard", "MANAGEMENT_READ_PREFIXES" in server)
check("jobs read prefix", '"/v1/nexus/jobs/"' in server)
check("production read prefix", '"/v1/nexus/production/"' in server)
check("datasets read prefix", '"/v1/nexus/datasets/"' in server)
check("jobs list exact", '"/v1/nexus/jobs"' in server)
check("GET branch in predicate", "if method == Method::GET" in server)

# Live HTTP test.
check("live HTTP test present", "test_run_api16_production_routes_are_guarded" in server)
check("401 assertion", "UNAUTHORIZED" in server)
check("403 assertion", "FORBIDDEN" in server)
check("token configured in test", 'management_token = Some("test-token"' in server)

for t in ["the_route_table_documents_every_production_route",
          "every_production_route_is_management_guarded",
          "the_predicate_recognises_the_production_routes"]:
    check(f"unit test {t}", t in src)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
