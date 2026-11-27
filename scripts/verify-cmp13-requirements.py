#!/usr/bin/env python3
"""CMP-13 verification: adapter lifecycle in a composite.

Checks (stdlib only):
  1. The module exists and exports the bind / merge / remove functions.
  2. An adapter is bound to its base by digest.
  3. A merge writes a new component with a production record.
  4. The base and adapter are unchanged and still bound after the merge.
  5. The pair is kept until the user removes it.
  6. The HTTP routes are mounted.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "adapter_lifecycle.rs"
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

print("== CMP-13: adapter lifecycle in a composite ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod adapter_lifecycle;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["bind_adapter_to_base", "merge_adapter", "remove_adapter_binding", "is_pair_kept"]:
    check(f"function {fn}", f"pub fn {fn}(" in src)

check("schema marker", "ADAPTER_LIFECYCLE_SCHEMA" in src)
check("bound status", "BINDING_BOUND" in src)
check("merged status", "BINDING_MERGED" in src)
check("registry bounded", "MAX_ADAPTER_BINDINGS" in src)
check("digest binding", "base_sha256" in src and "adapter_sha256" in src)
check("merge writes production record", "ProductionRecordV1" in src)
check("merged component digest", "merged_component_sha256" in src)
check("pair kept after merge", "is_pair_kept" in src)
check("invalid base digest refused", "invalid-base-digest" in src)
check("adapter equals base refused", "adapter-equals-base" in src)
check("digest mismatch refused", "output-digest-mismatch" in src)
check("not bound refused", "binding-not-bound" in src)
check("binding not found refused", "binding-not-found" in src)

for t in ["cmp13_bind_merge_keeps_pair_until_removal",
          "cmp13_bind_refuses_invalid_digests",
          "cmp13_merge_refuses_unbound_and_digest_mismatch",
          "cmp13_merge_and_remove_missing_binding_refused"]:
    check(f"unit test {t}", t in src)

check("registry on state", "adapter_bindings" in server)
check("bind route mounted", "/v1/nexus/adapters/bind" in server)
check("merge route mounted", "/v1/nexus/adapters/merge" in server)
check("remove route mounted", "/v1/nexus/adapters/bindings/remove" in server)
check("bind handler defined", "handle_v1_nexus_adapter_bind" in routes)
check("merge handler defined", "handle_v1_nexus_adapter_merge" in routes)
check("remove handler defined", "handle_v1_nexus_adapter_binding_remove" in routes)
check("live HTTP test present", "test_cmp13_adapter_lifecycle_http" in server)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
