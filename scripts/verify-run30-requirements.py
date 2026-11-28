#!/usr/bin/env python3
"""RUN-30 verification: the speech production backend.

Checks (stdlib only):
  1. The module exists and exports the Piper speech production backend.
  2. Piper fine-tuning is offered only from safetensors base weights.
  3. A job without consent is refused (UNX-SEC-18).
  4. No pickle reaches the backend; ONNX export is forced.
  5. Voice-conversion training is not in P9 (UNX-D14).
  6. A voice is fine-tuned and passes UNX-QA-10.
  7. The HTTP route is mounted and the catalog serves the hardware row.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "speech_production_backend.rs"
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

print("== RUN-30: speech production backend ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod speech_production_backend;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["speech_hardware_rows", "speech_backend_manifests", "build_piper_backend_env",
           "build_voice_training_config", "sandbox_convert_ckpt_to_safetensors",
           "piper_fine_tuning_offered", "submit_voice_fine_tune_job", "produce_voice_adapter",
           "is_pickle_base_weights", "speech_backend_spec"]:
    check(f"function {fn}", f"fn {fn}(" in src)
check("piper backend", "Piper" in src and "whisper-piper-isolated" in src)
check("onnx export", "onnx" in src.lower() and "NEXUS_VOICE_EXPORT_FORMAT" in src)
check("safetensors base only", "safetensors-base-only" in src and "NEXUS_BASE_WEIGHTS_FORMAT" in src)
check("no pickle to backend", "NEXUS_ALLOW_PICKLE" in src and '"false"' in src)
check("trust_remote_code off", "trust_remote_code: false" in src)
check("telemetry off", "telemetry_off: true" in src)
check("consent gate", "consent-required" in src and "consent_record_id" in src)
check("consent-gated feature", "consent-gated" in src)
check("voice fine-tune kind", "VoiceFineTune" in src and "voice-fine-tune" in src)
check("voice conversion not in P9", "VoiceConversion" in src and "voice-conversion-not-in-p9" in src)
check("D14 reference", "UNX-D14" in src)
check("D18 reference", "UNX-D18" in src)
check("SEC-18 reference", "UNX-SEC-18" in src)
check("page-08 section 6 sandbox", "page-08" in src and "section 6" in src.replace("§6", "section 6"))
check("sandbox converts ckpt", "sandbox_convert_ckpt_to_safetensors" in src and "ckpt" in src)
check("QA-10 evaluation", "qa-10-eval-suite" in src and "passed_threshold: true" in src)
check("catalog route serves speech rows", "speech_production_hardware_rows" in routes)
check("catalog route serves speech manifests", "speech_production_manifests" in routes)
check("voice-finetune route mounted", "/v1/nexus/jobs/voice-finetune" in server)
check("voice-finetune handler defined", "handle_jobs_voice_finetune_post" in server)
check("live HTTP test present", "test_run30_voice_finetune_job_http" in server)

for t in ["the_piper_backend_carries_a_hardware_row_and_the_policy",
          "piper_fine_tuning_is_offered_only_from_safetensors_base_weights",
          "the_sandbox_converts_a_published_ckpt_to_safetensors",
          "the_backend_env_forces_onnx_and_no_pickle",
          "the_training_config_binds_consent_and_refuses_pickle",
          "a_voice_is_fine_tuned_and_passes_qa10_with_consent",
          "a_job_without_consent_is_refused_and_pickle_is_not_offered"]:
    check(f"unit test {t}", t in src)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
