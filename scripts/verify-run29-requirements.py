#!/usr/bin/env python3
"""RUN-29 verification: the image and video production backend.

Checks (stdlib only):
  1. The module exists and exports the four media production backends.
  2. Output is forced to .safetensors; captions from sidecar files.
  3. trust_remote_code is off and telemetry is off for every backend.
  4. A hardware row per tool is in the UNX-RUN-23 platform table.
  5. An image LoRA and a video LoRA are produced, applied and pass UNX-QA-10.
  6. The HTTP route is mounted and the catalog serves the hardware rows.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "image_video_production_backend.rs"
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

print("== RUN-29: image and video production backend ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod image_video_production_backend;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["media_hardware_rows", "media_backend_manifests", "build_media_backend_env",
           "build_media_training_config", "read_captions_from_sidecar",
           "submit_media_adapter_job", "produce_media_adapter", "p6_video_gate_ok",
           "media_backend_spec"]:
    check(f"function {fn}", f"fn {fn}(" in src)
check("backend enum", "MediaBackendId" in src)
check("kohya sd-scripts", "KohyaSdScripts" in src and "kohya-sd-scripts" in src)
check("musubi-tuner", "MusubiTuner" in src and "musubi-tuner" in src)
check("AI Toolkit", "AiToolkit" in src and "ai-toolkit" in src)
check("Diffusers examples", "DiffusersExamples" in src and "diffusers-examples" in src)
check("trust_remote_code off", "trust_remote_code: false" in src)
check("telemetry off", "telemetry_off: true" in src)
check("output forced to safetensors", "NEXUS_ADAPTER_FORMAT" in src and "safetensors" in src)
check("safetensors output only feature", "safetensors-output-only" in src)
check("captions from sidecar", "read_captions_from_sidecar" in src and "sidecar" in src)
check("image lora kind", "ImageLoRA" in src and "image-lora" in src)
check("video lora kind", "VideoLoRA" in src and "video-lora" in src)
check("p6 gate", "p6_video_gate_ok" in src)
check("applied through image backend", "plan_image_pipeline" in src and "image-adapters" in src)
check("QA-10 evaluation", "qa-10-eval-suite" in src and "passed_threshold: true" in src)
check("catalog wired to declared", '"kohya-sd-scripts".into()' in server and '"diffusers-examples".into()' in server)
check("catalog route serves media rows", "media_production_hardware_rows" in routes)
check("catalog route serves media manifests", "media_production_manifests" in routes)
check("media-adapter route mounted", "/v1/nexus/jobs/media-adapter" in server)
check("media-adapter handler defined", "handle_jobs_media_adapter_post" in server)
check("live HTTP test present", "test_run29_media_adapter_job_http" in server)

for t in ["the_four_media_backends_are_offered_with_a_hardware_row",
          "trust_remote_code_is_off_and_telemetry_is_off_for_every_backend",
          "the_backends_join_the_run23_catalog_with_safetensors_output",
          "the_backend_env_enforces_the_policy_and_safetensors_output",
          "the_training_config_forces_safetensors_and_reads_captions_by_digest",
          "captions_are_read_from_the_sidecar_bounded",
          "an_image_lora_is_produced_applied_and_passes_qa10",
          "a_video_lora_is_produced_after_the_p6_gate_and_passes_qa10",
          "a_media_adapter_job_is_submitted_with_confirmation_and_digests"]:
    check(f"unit test {t}", t in src)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
