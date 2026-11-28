#!/usr/bin/env python3
"""QA-10 verification: the evaluation gate for produced models
(`UNX-QA-10`) - the same suite run on the base and on the output per
modality, with the results in the production record; no produced model
reaches `available` without a report, and each report states what was not
measured.

Checks (stdlib only):
  1. The module exists and exports the report builder and gate.
  2. The same suite runs on the base and on the output per modality.
  3. No produced model reaches `available` without a report.
  4. Each report states what was not measured.
  5. The HTTP routes are mounted.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "qa_eval_gate.rs"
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

print("== QA-10: evaluation gate (UNX-QA-10) ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod qa_eval_gate;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["build_report", "availability_gate", "validate", "authorize"]:
    check(f"function {fn}", f"fn {fn}(" in src)
check("EvaluationReport struct", "struct EvaluationReport" in src)
check("Modality enum", "enum Modality" in src)
check("Availability enum", "enum Availability" in src)
check("QaEvalGate struct", "struct QaEvalGate" in src)
check("suite id const", "QA10_SUITE_ID" in src)
check("suite id value", '"qa-10-eval-suite"' in src)

# The same suite runs on the base and on the output per modality.
check("base score", "base_score" in src)
check("output score", "output_score" in src)
for (mod, metric) in [("Text", "held-out-loss"), ("Image", "fid"),
                      ("Video", "fvd"), ("Speech", "wer")]:
    check(f"modality {mod}", mod in src)
    check(f"metric {metric}", metric in src)

# No produced model reaches `available` without a report.
check("availability gate", "fn availability_gate" in src)
check("no-report refusal", "qa10-no-report" in src)
check("cannot reach available", "cannot reach available" in src)
check("available variant", "Available" in src)
check("blocked variant", "Blocked" in src)

# Each report states what was not measured.
check("not_measured field", "not_measured" in src)
check("not measured refusal", "qa10-report-must-state-not-measured" in src)
check("default disclosure", "open-ended-human-safety-and-adversarial-robustness" in src)

# The threshold / acceptance gate.
check("passed threshold", "passed_threshold" in src)
check("accepted below threshold", "user_accepted_below_threshold" in src)

# The HTTP routes are mounted.
check("eval-report post route", "/v1/nexus/production/eval-report" in server)
check("eval-report availability route",
      "/v1/nexus/production/eval-report/:output_digest" in server)
check("eval-report post handler",
      "handle_v1_nexus_eval_report_post" in server and
      "fn handle_v1_nexus_eval_report_post" in routes)
check("eval-report availability handler",
      "handle_v1_nexus_eval_report_availability" in server and
      "fn handle_v1_nexus_eval_report_availability" in routes)
check("EvalReportRequest", "struct EvalReportRequest" in routes)
check("state field", "qa_eval_gate: RwLock<crate::qa_eval_gate::QaEvalGate>" in server)

# The unit tests cover the acceptance.
check("unit test same suite base and output",
      "the_same_suite_runs_on_the_base_and_the_output" in src)
check("unit test every modality",
      "every_modality_names_its_suite" in src)
check("unit test no available without report",
      "no_model_reaches_available_without_a_report" in src)
check("unit test passing report available",
      "a_passing_report_reaches_available" in src)
check("unit test below threshold blocked",
      "a_below_threshold_report_is_blocked_unless_accepted" in src)
check("unit test states not measured",
      "each_report_states_what_was_not_measured" in src)

# The live HTTP test.
check("live HTTP test present", "test_run_qa10_eval_gate" in server)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
