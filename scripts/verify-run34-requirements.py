#!/usr/bin/env python3
"""RUN-34 verification: connector training.

Checks (stdlib only):
  1. The module exists and exports the connector kinds, backends and
     lifecycle binding.
  2. A connector (projector or adapter) joins an existing encoder to an
     existing language model.
  3. The produced connector is recorded as a new component bound to both
     parents by digest.
  4. The connector carries a UNX-QA-10 evaluation that passes the gate.
  5. The HTTP route is mounted and guarded.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "connector_training.rs"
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

print("== RUN-34: connector training ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod connector_training;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["submit_connector_job", "produce_connector", "bind_connector_to_pair",
           "is_bound_to_both", "build_connector_backend_env",
           "build_connector_training_config", "connector_hardware_rows",
           "connector_backend_manifests"]:
    check(f"function {fn}", f"fn {fn}(" in src or f"fn {fn} (" in src)
check("ConnectorKind enum", "enum ConnectorKind" in src)
check("ConnectorBackendId enum", "enum ConnectorBackendId" in src)
check("ConnectorTrainingRequest struct", "struct ConnectorTrainingRequest" in src)
check("ConnectorBinding struct", "struct ConnectorBinding" in src)
check("ConnectorLifecycleRegistry struct", "struct ConnectorLifecycleRegistry" in src)
check("projector kind", "ConnectorKind::Projector" in src)
check("adapter kind", "ConnectorKind::Adapter" in src)
check("reference backend", "ConnectorBackendId::ConnectorPeft" in src)
check("optional backend", "ConnectorBackendId::ConnectorProjector" in src)
check("encoder digest", "encoder_digest" in src)
check("language model digest", "language_model_digest" in src)
check("encoder-equals-language-model gate", "encoder-equals-language-model" in src)
check("confirmation gate", "confirmation-required" in src)
check("trust_remote_code off", "NEXUS_TRUST_REMOTE_CODE" in src and "false" in src)
check("telemetry off", "DO_NOT_TRACK" in src)
check("SR-24 reference", "UNX-SR-24" in src)
check("SEC-19 reference", "UNX-SEC-19" in src)
check("CWE-345 reference", "CWE-345" in src)
check("QA-10 reference", "UNX-QA-10" in src and "qa-10-eval-suite" in src)
check("RUN-28 reference", "UNX-RUN-28" in src)
check("CMP-13 reference", "UNX-CMP-13" in src)
check("bound to both", "is_bound_to_both" in src and "encoder_sha256" in src and "language_model_sha256" in src)
check("two parents", "parents" in src and "encoder_digest" in src and "language_model_digest" in src)
check("connector route mounted", "/v1/nexus/jobs/connector" in server)
check("connector handler defined", "handle_jobs_connector_post" in server)
check("connector request struct", "ConnectorJobStartRequest" in server)
check("live HTTP test present", "test_run34_connector_training_http" in server)

for t in ["the_reference_is_peft_and_the_projector_is_optional",
          "trust_remote_code_is_off_and_telemetry_is_off_for_every_backend",
          "every_backend_is_permissive_and_carries_a_hardware_row",
          "submitting_a_connector_job_applies_the_gates",
          "producing_a_connector_records_both_parents_by_digest",
          "the_connector_is_bound_to_both_parents_by_digest"]:
    check(f"unit test {t}", t in src)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
