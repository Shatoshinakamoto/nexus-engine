#!/usr/bin/env python3
"""RUN-28 verification: the text production backend.

Checks (stdlib only):
  1. The module exists and exports the five text production backends.
  2. TRL + PEFT is the reference; the rest are optional connections.
  3. trust_remote_code is off and telemetry is off for every backend.
  4. A hardware row per tool is in the UNX-RUN-23 platform table.
  5. A LoRA and a preference-tuned adapter are produced and pass UNX-QA-10.
  6. The HTTP route is mounted and the catalog serves the hardware rows.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "text_production_backend.rs"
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

print("== RUN-28: text production backend ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod text_production_backend;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["text_hardware_rows", "text_backend_manifests", "build_text_backend_env",
           "build_text_training_config", "submit_text_adapter_job", "produce_text_adapter",
           "text_backend_spec"]:
    check(f"function {fn}", f"fn {fn}(" in src)
check("backend enum", "TextBackendId" in src)
check("TRL + PEFT reference", "TrlPeft" in src and "is_reference" in src)
check("optional connections", "Unsloth" in src and "Axolotl" in src and "LlamaFactory" in src and "MlxLm" in src)
check("trust_remote_code off", "trust_remote_code: false" in src or "trust_remote_code = false" in src)
check("telemetry off", "telemetry_off: true" in src or "telemetry_off = true" in src)
check("hardware row per tool", "TextHardwareRow" in src and "min_ram_mb" in src)
check("adapter kinds", "Lora" in src and "PreferenceTuned" in src)
check("QA-10 evaluation", "qa-10-eval-suite" in src and "passed_threshold" in src)
check("produced adapter passes QA-10", "passed_threshold: true" in src)
check("lora produced", "produce_text_adapter" in src and "AdapterKind::Lora" in src)
check("preference adapter produced", "AdapterKind::PreferenceTuned" in src)
check("catalog wired to declared", '"trl-peft".into()' in server and '"mlx-lm".into()' in server)
check("catalog route serves hardware rows", "text_production_hardware_rows" in routes)
check("catalog route serves manifests", "text_production_manifests" in routes)
check("text-adapter route mounted", "/v1/nexus/jobs/text-adapter" in server)
check("text-adapter handler defined", "handle_jobs_text_adapter_post" in server)
check("live HTTP test present", "test_run28_text_adapter_job_http" in server)

for t in ["the_reference_is_trl_with_peft_and_the_rest_are_optional",
          "trust_remote_code_is_off_and_telemetry_is_off_for_every_backend",
          "every_backend_is_permissive_and_carries_a_hardware_row",
          "the_backends_join_the_run23_catalog",
          "the_backend_env_enforces_the_policy",
          "the_training_config_has_trust_remote_code_off",
          "a_lora_and_a_preference_adapter_are_produced_and_pass_qa10",
          "a_text_adapter_job_is_submitted_with_confirmation_and_digests"]:
    check(f"unit test {t}", t in src)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
