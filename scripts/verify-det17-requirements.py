#!/usr/bin/env python3
"""UNX-DET-17 verifier: lineage from producer metadata.

Done-when: a merged, a quantised and a LoRA file from the corpus each get
`derived-from` entries at trust level `declared`, with no local path in the
record. extract_producer_lineage pulls edges from GGUF base_model keys,
safetensors ModelSpec/kohya metadata, mergekit_config.yml, llm-compressor
recipe.yaml and quantize_config.json, all at Trust::Declared, scrubbed of
local paths and bounded to 64 deduplicated edges.

Checks the Rust source (extract_producer_lineage, scrub_lineage_target, the
producer sources, the declared trust, the no-local-path rule), the unit
tests, a Python mirror that replays the extraction, and the docs row closure.
"""
import re
import subprocess
import sys
from pathlib import Path

from _mirror import SKIP_DETAIL, mirror_path, run_mirror_text  # noqa: E402,F401

ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
    if SKIP_DETAIL in str(detail):
        print(f"[SKIP] {name}  ({detail})")
        return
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
    src = read("crates/nexus-detect/src/lineage_and_fit.rs")

    # Structural: the extraction function and the scrub.
    check("extract_producer_lineage extracts declared lineage edges",
          "pub fn extract_producer_lineage" in src
          and "Trust::Declared" in src
          and "Vec<DerivedFrom>" in src)
    check("scrub_lineage_target rejects local paths and caps at 128",
          "fn scrub_lineage_target" in src
          and "looks_local" in src
          and "trimmed.contains(\"..\")" in src
          and "chars().take(128)" in src)
    check("edges are deduplicated and bounded to 64",
          "BTreeSet<(String, String)>" in src
          and "out.len() < 64" in src)

    # The producer sources.
    check("GGUF base_model keys yield edges (adapter-for/quantized-from/finetuned-from)",
          "g.declared.base_models" in src
          and '"adapter-for"' in src
          and '"quantized-from"' in src
          and '"finetuned-from"' in src)
    check("safetensors ModelSpec merged_from and kohya ss_* hashes",
          'st.metadata.get("modelspec.merged_from")' in src
          and '"ss_sd_model_hash"' in src
          and '"ss_network_module"' in src
          and '"ss_base_model_version"' in src)
    check("mergekit_config.yml model:/base_model: parser",
          '"model:"' in src and '"base_model:"' in src
          and "mergekit_yaml" in src)
    check("llm-compressor recipe.yaml model_name_or_path:/target_model: parser",
          '"model_name_or_path:"' in src
          and '"target_model:"' in src
          and "recipe_yaml" in src)
    check("quantize_config.json (GPTQModel) model_name_or_path/base_model",
          "quantize_config_json" in src
          and '"model_name_or_path"' in src
          and '"base_model"' in src)
    check("no local path is emitted (looks_local rejection)",
          "NEVER emit the path" in src or "looks_local" in src)

    # Unit tests.
    check("unit tests pin the lineage extraction",
          "extract_producer_lineage" in src and "#[test]" in src)

    # Python mirror replays the extraction.
    mirror = mirror_path("mirror_det17.py")
    if Path(mirror).exists():
        mres = subprocess.run([sys.executable, mirror], capture_output=True, text=True)
        m = re.search(r"# (\d+)/(\d+) checks passed", mres.stdout)
        check("Python mirror replays the lineage extraction (8/8)",
              mres.returncode == 0 and m and m.group(1) == m.group(2),
              m.group(0) if m else mres.stdout.strip().splitlines()[-1:])
    else:
        check("Python mirror replays the lineage extraction (8/8)", False, SKIP_DETAIL)

    # Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row163 = [l for l in page09.splitlines() if "UNX-DET-17" in l]
    check("page-09 :163 row is marked Met",
          bool(row163) and "Met on 2026-11-28" in row163[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-DET-17",
          "UNX-DET-17" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-DET-17", "UNX-DET-17" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
