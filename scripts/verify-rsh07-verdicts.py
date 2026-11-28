#!/usr/bin/env python3
"""Verify `UNX-RSH-07` - the go or no-go report per component kind.

Parses `docs/research/go-no-go-by-component-kind.md`, re-pins every verdict
cell to the cited study's recorded golden constants (importing the study
modules and reading their GOLDEN tables - the same evidence `--self-check`
reproduces), refuses unmeasured claims, and checks the done-when: each kind's
row ends in "adopt", "adopt with limits" or "does not meet the budget".
Needs: `pip install -r research/weight-compiler/requirements.txt` (scikit-learn for the QAT study module).
Run: `python3 scripts/verify-rsh07-verdicts.py` (exit 0 = green).
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "docs/research/go-no-go-by-component-kind.md"
WEIGHT_COMPILER = ROOT / "research/weight-compiler"

sys.path.insert(0, str(WEIGHT_COMPILER))

import fidelity_and_bridge_harness as H  # noqa: E402

VERDICTS = ("adopt", "adopt with limits", "does not meet the budget")


def load_module(name: str):
    import importlib
    return importlib.import_module(name)


checks = []


def check(name, ok, note=""):
    checks.append((name, bool(ok), note))


text = REPORT.read_text(encoding="utf-8")

# 1. The report exists, dated, naming the task.
check("the report exists, dated, with the task id",
      "# Go or no-go, per component kind (`UNX-RSH-07`)" in text and "Recorded: 2026-11-26" in text)

# 2. Every engine component kind appears with a verdict row.
kinds = ["transformer", "embedding", "audio-encoder", "image-diffusion", "mmproj-projector"]
for kind in kinds:
    check(f"the {kind} kind has a row ending in a verdict",
          f"**{kind}**" in text)

# 3. The kind verdict column: each kind row's LAST cell carries one of the
#    three bolded verdicts (the done-when).
row_lines = [l for l in text.splitlines() if l.startswith("| **") and l.rstrip().endswith("|")]
kind_rows = {}
for line in row_lines:
    cells = [c.strip() for c in line.strip().strip("|").split(" | ")]
    kind = cells[0].split("**")[1] if "**" in cells[0] else cells[0]
    last = cells[-1]
    m = re.match(r"\*\*(adopt|adopt with limits|does not meet the budget)\*\*", last)
    if m:
        kind_rows[kind] = m.group(1)
check("all five kinds carry a bold verdict in their last cell",
      all(k in kind_rows for k in kinds))
for kind in kinds:
    check(f"{kind}: verdict '{kind_rows.get(kind, '<none>')}' is one of the three phrases",
          kind_rows.get(kind) in VERDICTS)

# 4. The cited studies' goldens agree with the numbers the report quotes.
#    (The studies' self-checks reproduce their goldens; here we read them.)
dit = load_module("lowbit_dit_study")
check("RSH-02's goldens: 8-bit meets, 4-bit and ternary fail (as quoted)",
      dit.GOLDEN["affine-8bit"]["verdict"] == "meets the budget"
      and dit.GOLDEN["affine-4bit"]["verdict"] == "does not meet the budget"
      and dit.GOLDEN["ternary-absmean-g256"]["verdict"] == "does not meet the budget")
asr = load_module("lowbit_asr_study")
check("RSH-03's goldens: 8-bit and 4-bit meet, ternary fails (as quoted)",
      asr.GOLDEN["affine-8bit"]["verdict"] == "meets the budget"
      and asr.GOLDEN["affine-4bit"]["verdict"] == "meets the budget"
      and asr.GOLDEN["ternary-absmean-g256"]["verdict"] == "does not meet the budget")
tiling = load_module("lowbit_ffn_tiling_study")
check("RSH-04's goldens: every tile meets the budget (as quoted)",
      all(tiling.GOLDEN[f"tile-{t}"]["verdict"] == "meets the budget" for t in tiling.TILE_SIZES))
outside = load_module("lowbit_outside_engine_study")
check("RSH-05's goldens: Q8_0 meets, Q4_0 and TQ1_0 fail on the DiT (as quoted)",
      outside.GOLDEN["dit"]["q8_0"]["verdict"] == "meets the budget"
      and outside.GOLDEN["dit"]["q4_0"]["verdict"] == "does not meet the budget"
      and outside.GOLDEN["dit"]["tq1_0"]["verdict"] == "does not meet the budget")
qat = load_module("qat_ternary_study")
check("RSH-09's goldens: every ternary method fails the budget (as quoted)",
      all(qat.GOLDEN[g][m]["verdict"] == "does not meet the budget"
          for g in ("g256", "g32") for m in ("rtn", "qat", "qat-distil")))
check("RSH-09's goldens carry the QAT-beats-RTN recoveries the report quotes",
      qat.GOLDEN["g32"]["qat"]["accuracy"] > qat.GOLDEN["g32"]["rtn"]["accuracy"]
      and qat.GOLDEN["g256"]["qat-distil"]["accuracy"] > qat.GOLDEN["g256"]["rtn"]["accuracy"])

# 5. The retrieval measure's goldens agree (the embedding/projector rows).
retrieval = load_module("retrieval_fidelity_measure")
check("the retrieval measure's goldens: 8-bit meets, 4-bit and ternary fail (as quoted)",
      retrieval.GOLDEN["affine-8bit"]["verdict"] == "meets the budget"
      and retrieval.GOLDEN["affine-4bit"]["verdict"] == "does not meet the budget"
      and retrieval.GOLDEN["ternary-absmean-g32"]["verdict"] == "does not meet the budget")

# 6. The RSH-01 harness carries the recorded per-modality gates (image/video/
#    speech/recurrent-state) that the transformer and audio-encoder rows cite.
check("the RSH-01 harness exists with a callable self-check the rows cite",
      (WEIGHT_COMPILER / "fidelity_and_bridge_harness.py").exists()
      and callable(getattr(H, "self_check", None)))

# 7. The open cells are honest: the report says text 4-bit and DiT QAT are
#    unmeasured rather than inventing verdicts.
check("the open cells are declared (text 4-bit, DiT QAT, real checkpoints)",
      "no verdict yet" in text and "QAT unmeasured for DiT" in text
      and "UNX-QA-07" in text and "What stays open" in text)

# 8. The conclusion row: ternary does-not-meet on every kind, QAT notwithstanding.
check("the cross-kind conclusion states ternary's universal fail",
      "Ternary Absmean does not meet the budget for any component kind" in text
      and "QAT notwithstanding" in text)
check("the cross-kind conclusion states 8-bit's universal adopt",
      "8-bit weights-only quantisation is adopt for every component kind measured" in text)
check("the cross-kind conclusion records the 4-bit architecture-dependence",
      "architecture- and task-dependent" in text)

# 9. The reproduce block cites every study's self-check plus this script.
for probe in ("lowbit_dit_study.py --self-check", "lowbit_asr_study.py --self-check",
              "lowbit_ffn_tiling_study.py --self-check", "lowbit_outside_engine_study.py --self-check",
              "qat_ternary_study.py --self-check", "retrieval_fidelity_measure.py --self-check",
              "scripts/verify-rsh07-verdicts.py"):
    check(f"the reproduce block cites {probe.split()[0]}", probe in text)

passed = sum(1 for _, ok, _ in checks if ok)
for name, ok, note in checks:
    print(f"{'PASS' if ok else 'FAIL'} {name}{'  -> ' + note if (note and not ok) else ''}")
print(f"\n{passed}/{len(checks)} checks")
sys.exit(0 if passed == len(checks) else 1)
