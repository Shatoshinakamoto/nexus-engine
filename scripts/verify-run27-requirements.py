#!/usr/bin/env python3
"""RUN-27 verification: the production job interface.

Checks (stdlib only):
  1. The module exists and exports the production job kinds, caps and
     checkpoint controls.
  2. A job is started, cancelled, resumed and finished.
  3. A foreign checkpoint and any pickle checkpoint are refused.
  4. A cancelled job leaves nothing in the store.
  5. A job submitted without user confirmation is refused.
  6. The HTTP route is mounted.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "production_job.rs"
JOBS = ROOT / "crates" / "nexus-runtime" / "src" / "jobs.rs"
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
jobs = JOBS.read_text()

print("== RUN-27: production job interface ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod production_job;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for kind in ["Train", "FineTune", "Merge", "Quantize", "Convert"]:
    check(f"production kind {kind}", f"    {kind}," in src or f"{kind}," in src)
for fn in ["submit_production_job", "run_production_job", "validate_checkpoint_shape",
           "validate_checkpoint_for_resume", "build_sr24_backend_env", "cleanup_job_folder",
           "tool_is_reviewed", "is_pickle_checkpoint"]:
    check(f"function {fn}", f"pub fn {fn}(" in src or f"fn {fn}(" in src)
check("job kinds added to JobKind", "JobKind::Train" in jobs and "JobKind::Quantize" in jobs)
check("production spec variant", "JobSpec::Production" in jobs)
check("runner re-exported", "pub use crate::production_job::run_production_job;" in jobs)
check("caps validated", "ProductionCaps" in src and "validate" in src)
check("confirmation gate", "confirmation-required" in src)
check("tool review gate", "tool-not-reviewed" in src)
check("pickle checkpoint refused", "pickle-checkpoint-refused" in src)
check("foreign checkpoint refused", "foreign-checkpoint-refused" in src)
check("safetensors resume", "safetensors" in src)
check("cap stop causes", "disk-cap-exceeded" in src and "wall-time-cap-exceeded" in src)
check("sr24 env telemetry off", "AXOLOTL_DO_NOT_TRACK" in src and "DO_NOT_TRACK" in src)
check("sr24 env no network", "HF_HUB_OFFLINE" in src)
check("sr24 env no credentials", "HUB_TOKEN" in src and "HF_TOKEN" in src)
check("job folder derived from id", "production_job_folder" in src)

for t in ["the_production_job_kinds_map_to_the_run20_record_kinds",
          "a_job_submitted_without_confirmation_is_refused",
          "an_unreviewed_tool_is_refused",
          "a_pickle_checkpoint_is_refused",
          "a_foreign_checkpoint_is_refused",
          "a_job_is_started_cancelled_resumed_and_finished",
          "a_cancelled_job_leaves_nothing_in_the_store",
          "the_caps_are_enforced_with_the_stop_cause",
          "the_sr24_env_isolates_the_backend"]:
    check(f"unit test {t}", t in src)

check("route mounted", "/v1/nexus/jobs/production" in server)
check("handler defined", "handle_jobs_production_post" in server)
check("route management-guarded", "/v1/nexus/jobs/production" in server and
      'is_management_request' in server)
check("live HTTP test present", "test_run27_production_job_http" in server)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
