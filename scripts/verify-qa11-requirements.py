#!/usr/bin/env python3
"""UNX-QA-11 verifier: reproducibility of recipes.

Done-when: a merge and a quantisation re-run to the same digest; a training run
re-runs within a stated tolerance, or the cause of the difference is recorded.

Checks that merge/quantise determinism is stated and verified, the training
tolerance is stated, the production record is digest-keyed, the harness runs,
and the docs row is closed as Met.
"""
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
    src = read("crates/nexus-runtime/src/production_job.rs")
    h = read("scripts/qa11-recipe-reproducibility.py")

    # 1. Merge and quantise are job kinds on the production record.
    check("merge and quantise are job kinds on the production record",
          "Merge" in src and "Quantize" in src)

    # 2. The production record is digest-keyed (UNX-D18).
    check("the production record is digest-keyed (UNX-D18)",
          "digest" in src and "job_folder_digest" in src)

    # 3. Merge and quantise re-run to the same digest (stated + verified).
    check("a merge and a quantisation re-run to the same digest",
          "same digest" in h and "d_merge1 == d_merge2" in h and "d_q1 == d_q2" in h)

    # 4. The training tolerance is stated.
    check("the training tolerance is stated (deterministic adapter digest equal)",
          "deterministic_adapter_digest_equal" in h)
    check("the training tolerance is stated (non-deterministic metric + named cause)",
          "nondeterministic_metric_within" in h and "difference_cause_recorded" in h)

    # 5. The training recipe binds base model and dataset by content digest.
    tsrc = read("crates/nexus-runtime/src/text_production_backend.rs")
    check("the training recipe binds base model and dataset by content digest",
          "base_model_digest" in tsrc and "dataset_digest" in tsrc)

    # 6. The harness runs and passes.
    r = subprocess.run(["python3", "scripts/qa11-recipe-reproducibility.py"],
                       capture_output=True, text=True, cwd=ROOT)
    out = (r.stdout or "") + (r.stderr or "")
    check("the measurement harness runs and passes",
          "all checks passed" in out and r.returncode == 0,
          out.strip().splitlines()[-1] if out.strip() else "no output")

    # 7. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-QA-11`")), "")
    check("page-09 :319 closes UNX-QA-11 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-QA-11",
          "UNX-QA-11" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-QA-11 closure",
          "UNX-QA-11" in ch and ("reproduc" in ch.lower() or "digest" in ch.lower()))

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
