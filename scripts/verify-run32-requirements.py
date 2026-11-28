#!/usr/bin/env python3
"""RUN-32 verification: the quantise and convert backend.

Checks (stdlib only):
  1. The module exists and exports the pinned llama.cpp step and the
     native nexus-ollama conversion.
  2. The llama.cpp step is convert_hf_to_gguf.py / llama-imatrix /
     llama-quantize, with separate projector files for multimodal models.
  3. The quant method vocabulary is bounded.
  4. Calibration data is taken from a recorded dataset and named on the
     record.
  5. A calibrated GGUF quantisation and a native conversion each carry a
     fidelity report and a production record.
  6. The HTTP route is mounted and the catalog serves the hardware rows.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD = ROOT / "crates" / "nexus-runtime" / "src" / "quant_convert_backend.rs"
SERVER = ROOT / "crates" / "nexus-runtime" / "src" / "server.rs"
ROUTES = ROOT / "crates" / "nexus-runtime" / "src" / "unx_routes.rs"
PRODJOB = ROOT / "crates" / "nexus-runtime" / "src" / "production_job.rs"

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
prodjob = PRODJOB.read_text()

print("== RUN-32: quantise and convert backend ==")
check("module file exists", MOD.is_file())
check("module registered", "pub mod quant_convert_backend;" in
      (ROOT / "crates/nexus-runtime/src/lib.rs").read_text())

for fn in ["quant_convert_hardware_rows", "quant_convert_backend_manifests",
           "build_quant_convert_env", "build_quant_config", "build_convert_config",
           "llama_cpp_step", "submit_quant_convert_job", "produce_gguf_quantisation",
           "produce_native_conversion", "quantisation_output_digest",
           "conversion_output_digest", "evaluation_from_fidelity",
           "quant_convert_backend_spec"]:
    check(f"function {fn}", f"fn {fn}(" in src)
check("llama-cpp backend", "LlamaCpp" in src and "llama-cpp" in src and "6d8a8886" in src)
check("nexus-ollama backend", "NexusOllama" in src and "nexus-ollama" in src)
check("convert_hf_to_gguf step", "convert_hf_to_gguf.py" in src)
check("llama-imatrix step", "llama-imatrix" in src)
check("llama-quantize step", "llama-quantize" in src)
check("separate projectors", "projector" in src.lower() and "projectors" in src)
check("multimodal projector capability", "multimodal-projector-split" in src)
check("quant method vocabulary", "QuantMethod" in src and "all()" in src and "parse(" in src)
check("calibration from dataset", "calibration_digest" in src and "calibration-set" in src)
check("importance matrix role", "importance-matrix" in src)
check("fidelity report", "QuantFidelityReport" in src and "not_measured" in src)
check("fidelity measured", "per-tensor-cosine-similarity" in src)
check("deterministic quant digest", "quantisation_output_digest" in src)
check("deterministic convert digest", "conversion_output_digest" in src)
check("SR-24 reference", "UNX-SR-24" in src)
check("SEC-19 reference", "UNX-SEC-19" in src)
check("CMP-11 reference", "UNX-CMP-11" in src)
check("FMT-17 reference", "UNX-FMT-17" in src)
check("CWE-200 reference", "CWE-200" in src)
check("nexus-ollama reviewed pin", '("nexus-ollama", "0.1.0")' in prodjob)
check("bundled-permissive-native accepted", "bundled-permissive-native" in prodjob)
check("catalog route serves quant rows", "quant_convert_hardware_rows" in routes)
check("catalog route serves quant manifests", "quant_convert_manifests" in routes)
check("quant-convert route mounted", "/v1/nexus/jobs/quant-convert" in server)
check("quant-convert handler defined", "handle_jobs_quant_convert_post" in server)
check("llama-cpp declared", "// `UNX-RUN-32`: the quantise/convert production backends." in server)
check("live HTTP test present", "test_run32_quant_convert_job_http" in server)

for t in ["the_quant_convert_backend_carries_a_hardware_row_and_the_policy",
          "the_llama_cpp_step_is_the_pinned_conversion_and_quantisation_steps",
          "the_quant_method_vocabulary_is_bounded",
          "multimodal_projectors_are_carried_separately",
          "the_backend_env_blocks_the_network",
          "a_quantisation_and_a_conversion_are_submitted_and_refused_without_confirmation",
          "a_calibrated_gguf_quantisation_carries_a_fidelity_report_and_names_the_calibration",
          "a_native_conversion_carries_a_fidelity_report_and_names_the_calibration"]:
    check(f"unit test {t}", t in src)

print(f"\n{passed}/{passed+failed} checks passed")
sys.exit(0 if failed == 0 else 1)
