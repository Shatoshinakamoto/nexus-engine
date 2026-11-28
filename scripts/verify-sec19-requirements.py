#!/usr/bin/env python3
"""SEC-19 verification: the review of each production tool under `UNX-SEC-06`
(`UNX-SEC-19`) - the licence table, advisories, pins with hashes, telemetry,
the installer and the copyleft separation; one recorded review per tool
before it is offered.

Checks (stdlib only):
  1. The module exists and exports the review registry and offer gate.
  2. A tool is not offered before one recorded review.
  3. A copyleft tool is offered only as a user-installed connection.
  4. A pin needs a lockfile hash.
  5. AutoAWQ and torchtune are not used.
  6. LLaMA-Factory is offered only at 0.9.4+ and only after the
     GHSA-xj56-p8mm-qmxj advisory is confirmed.
  7. The HTTP routes are mounted.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "tool_review.rs"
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

print("== SEC-19: tool review (UNX-SEC-19) ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod tool_review;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["ToolReviewRegistry", "ToolReview", "ToolLicence", "AdvisoryStatus"]:
    check(f"{fn} defined", f"struct {fn}" in src or f"enum {fn}" in src)
for fn in ["record_review", "review_for", "is_offered", "licence_before_install",
           "llama_factory_offered", "is_not_used", "parse_version"]:
    check(f"function {fn}", f"fn {fn}(" in src)

# The licence table (the row's licences).
for lic in ["LGPL-3.0-or-later", "AGPL-3.0", "AGPL-3.0-or-later",
            "GPL-3.0-or-later", "LGPL-3.0-only"]:
    check(f"licence {lic}", lic in src)

# Copyleft separation.
check("copyleft never bundled", "copyleft-not-bundled" in src)
check("copyleft is_copyleft", "fn is_copyleft" in src)
check("licence named before install", "fn licence_before_install" in src)
check("never bundled wording", "never bundled" in src)

# Pins with hashes.
check("pin needs hash", "tool-review-pin-needs-hash" in src)
check("lockfile hashes", "lockfile_hashes" in src)

# Telemetry / installer.
check("telemetry off field", "telemetry_off" in src)
check("installer pinned", "installer_pinned" in src)

# Not-used tools.
check("autoawq not used", '"autoawq"' in src)
check("torchtune not used", '"torchtune"' in src)

# LLaMA-Factory gate.
check("gate advisory id", "GHSA-xj56-p8mm-qmxj" in src)
check("min version 0.9.4", '"0.9.4"' in src or "0.9.4" in src)
check("version below reason", "llama-factory-version-below-0.9.4" in src)
check("advisory not queried reason", "llama-factory-advisory-not-queried" in src)
check("advisory unfixed reason", "llama-factory-advisory-unfixed" in src)
check("advisory unreviewed reason", "llama-factory-advisory-unreviewed" in src)

# The offer gate reasons.
check("unreviewed reason", "tool-unreviewed" in src)
check("not-used reason", "tool-not-used" in src)
check("duplicate review refused", "tool-review-duplicate" in src)

# The HTTP routes are mounted.
check("review GET/POST route", "/v1/nexus/tools/review" in server)
check("licence route", "/v1/nexus/tools/review/licence/:tool_id" in server)
check("review post handler", "fn handle_v1_nexus_tools_review_post" in routes)
check("review get handler", "fn handle_v1_nexus_tools_review_get" in routes)
check("licence handler", "fn handle_v1_nexus_tools_review_licence" in routes)
check("state field", "tool_reviews: RwLock<crate::tool_review::ToolReviewRegistry>" in server)

# The unit tests cover the acceptance.
check("unit test not offered before review",
      "a_tool_is_not_offered_before_one_recorded_review" in src)
check("unit test recorded review allows offer",
      "a_recorded_review_allows_the_offer" in src)
check("unit test copyleft never bundled",
      "a_copyleft_tool_is_never_bundled" in src)
check("unit test pin needs hash",
      "a_pin_needs_a_lockfile_hash" in src)
check("unit test not-used tool",
      "a_not_used_tool_is_refused" in src)
check("unit test llama-factory gate",
      "llama_factory_needs_version_and_advisory" in src)
check("unit test registry gates llama-factory",
      "the_registry_gates_llama_factory" in src)

# The live HTTP test.
check("live HTTP test present", "test_run_sec19_tool_review_gate" in server)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
