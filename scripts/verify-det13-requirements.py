#!/usr/bin/env python3
"""UNX-DET-13 verifier: resource estimate per component and per pipeline from
header sizes, feeding the fit label.

Checks:
  1. `estimate_model_fit` exists in lineage_and_fit.rs and returns a labelled
     estimate (`is_estimate`, `assumptions`) - the Done-when "Every estimate
     names its inputs and is labelled an estimate".
  2. The weights term comes from header-derived bytes (resources.total_bytes,
     estimated_ram_bytes, or param-derived), never from loading weights.
  3. The estimate feeds the fit label (`badge_label` derived from the verdict).
  4. The runtime comparison records the error: `fit_estimate_vs_measured_load_error_is_recorded`
     drives the fit route + a real load and bounds the weights / overhead /
     KV-state errors.
  5. A published real-model comparison: the Python mirror replays
     `estimate_model_fit` + `estimate_weights_from_params` over the real
     TinyLlama-1.1B-Chat header fixture and shows the weights estimate is
     byte-exact against the measured header-summed load (BF16 == params*2),
     with the error recorded and bounded.
  6. `estimate_weights_from_params` honours the encoding table.
  7. Docs: page-09 :159 row, CHANGELOG, ROADMAP_STATUS mention the real-model
     comparison.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

failures = []
passes = []


def check(name, ok, detail=""):
    mark = "PASS" if ok else "FAIL"
    line = f"[{mark}] {name}"
    if detail:
        line += f"  ({detail})"
    print(line)
    if ok:
        passes.append(name)
    else:
        failures.append((name, detail))


def read(rel):
    return (ROOT / rel).read_text()


def main():
    rs = read("crates/nexus-detect/src/lineage_and_fit.rs")
    fit_test = read("crates/nexus-runtime/tests/runtime_integration.rs")

    # 1. estimate_model_fit exists and returns a labelled estimate.
    check("estimate_model_fit defined", "pub fn estimate_model_fit(" in rs)
    check("FitEstimate has is_estimate field",
          "pub is_estimate: bool" in rs and "is_estimate: true" in rs)
    check("FitEstimate has assumptions field",
          "pub assumptions: Vec<String>" in rs)

    # 2. Weights term from header-derived bytes, not a load.
    check("weights term uses resources.total_bytes / estimated_ram_bytes",
          "r.total_bytes.or(r.estimated_ram_bytes)" in rs)
    check("weights term falls back to param-derived estimate",
          "estimate_weights_from_params" in rs)
    check("assumptions disclose header-only estimate",
          "Header-only estimate; weights were not loaded or executed." in rs)

    # 3. Estimate feeds the fit label.
    check("badge_label derived from verdict",
          "badge_label: verdict.label()" in rs)
    check("FitVerdict has a label()",
          "pub fn label(self) -> &'static str" in rs)

    # 4. Runtime comparison records the error.
    check("measured-load comparison test exists",
          "fn fit_estimate_vs_measured_load_error_is_recorded" in fit_test)
    check("test drives the fit route",
          "/nexus/models/fit?path=tiny-llama.nexus" in fit_test)
    check("test measures resident_bytes from a real load",
          "engine.resident_bytes()" in fit_test)
    check("test asserts is_estimate on the route response",
          'fit["is_estimate"], serde_json::Value::Bool(true)' in fit_test)
    check("test asserts assumptions name inputs",
          'fit["assumptions"]' in fit_test and "names its inputs" in fit_test)
    check("test bounds the weights error (< 0.01)",
          "weights_error as f64 / container_bytes.max(1) as f64) < 0.01" in fit_test)
    check("test records overhead error and bounds it",
          "overhead_error > 0 && overhead_error <= 160 * 1024 * 1024" in fit_test)
    check("test records the KV/state error",
          "state_error = kv_est.saturating_sub(resident)" in fit_test)
    check("test prints the comparison line",
          "UNX-DET-13 comparison" in fit_test)

    # 5. Published real-model comparison: run the Python mirror over the real
    #    TinyLlama-1.1B-Chat header fixture.
    fixture = json.loads(read("tests/fixtures/unx-headers/tinyllama-1.1b-chat.json"))
    check("tinyllama real-model header fixture present",
          fixture.get("source", {}).get("id") == "tinyllama-1.1b-chat"
          and len(fixture["tensors"]) >= 100,
          f"{len(fixture['tensors'])} tensors")

    mirror = "/home/user/patches/mirror_det13.py"
    if Path(mirror).exists():
        res = subprocess.run([sys.executable, mirror, str(ROOT)],
                             capture_output=True, text=True)
        out = res.stdout
        n_pass = _count_passes(out)
        total = _count_checks(out)
        check("Python mirror replays the recognisers over the real model",
              res.returncode == 0 and n_pass == total,
              f"{n_pass}/{total}")
        check("mirror: weights estimate byte-exact vs measured tensor bytes",
              "weights estimate == measured tensor bytes (BF16 byte-exact)" in out
              and "err=0" in out)
        check("mirror: weights error recorded and bounded",
              "weights error recorded and bounded (< 0.01)" in out)
    else:
        check("Python mirror replays the recognisers over the real model",
              False, "mirror_det13.py not found")

    # 6. estimate_weights_from_params encoding table.
    def encoding_mapped(enc, bits_x2):
        # Match either `"enc" => N,` or an arm listing `"enc" | ... => N,`.
        for line in rs.splitlines():
            if f'"{enc}"' in line and f"=> {bits_x2}" in line:
                return True
        return False

    for enc, bits_x2 in [("f32", 64), ("bf16", 32), ("q4_k_m", 9),
                         ("q8_0", 17), ("ternary-hybrid", 4)]:
        check(f"encoding table maps {enc} to {bits_x2} bits/2",
              encoding_mapped(enc, bits_x2))

    # 7. Docs.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row159 = [l for l in page09.splitlines() if "UNX-DET-13" in l]
    row_ok = bool(row159) and "real-model comparison" in row159[0]
    check("page-09 :159 row documents the real-model comparison", row_ok)

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG mentions UNX-DET-13 real-model comparison",
          "UNX-DET-13" in changelog and "real-model comparison" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS mentions UNX-DET-13 real-model comparison",
          "UNX-DET-13" in status and "real-model comparison" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


def _count_passes(out):
    return out.count("[PASS]")


def _count_checks(out):
    # mirror prints "# N/M checks passed"
    m = re.search(r"# (\d+)/(\d+) checks passed", out)
    return int(m.group(2)) if m else _count_passes(out)


if __name__ == "__main__":
    main()
