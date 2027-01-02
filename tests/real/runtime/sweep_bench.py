#!/usr/bin/env python3
"""tests/real/runtime/sweep_bench.py -- real-model benchmark of the sweep modes (RR-SWEEP-01).

Purpose:
    Runs `nexus-runtime sweep` with a real native model over a planted-fact corpus and compares the sweep modes
    the owner asked for (2026-11-30): the one-shot "full audit" run (every slice in one prompt, how a model runs
    today), the full sweep in cycles, "sweep N cycles", "sweep till answered" (sequential, BM25-ranked, doubling),
    and incremental sweeps (one cycle per call, resumed with the saved state). It records accuracy, cycles,
    prompt/generated tokens and wall time per (question, configuration), and an accuracy/cost summary.
    Hypotheses tested: EXP-SWP-01 and EXP-SWP-02 in docs/research/selective-retrieval-plan.md.
    2026-12-07 (SWP-B4): `--set paraphrase` asks the same planted facts in other words (little word overlap with the
    fact sentence, EXP-SWP-04) and `--set twohop` asks questions whose answer needs two facts planted in different
    slices (EXP-SWP-03). New configurations run the opt-in extras (sweep_plus.rs) through `--extras`: the rule router
    (`auto_ranked`), HyDE (`hyde_k3`), two-level (`two_level_k3`), 3-way votes (`votes3_k3`), a confidence floor
    (`floor06_k3`) and a 2-shard map-merge (`map_merge2_k3`).
Inputs:
    argv: path to the nexus-runtime binary, path to a native model (.nexus), --out results folder (must not exist),
    optional --questions N, --configs name,name, --set planted|paraphrase|twohop. The corpus is generated deterministically (seeded), so every run
    sees the same slices; facts are planted at known slices.
Outputs:
    <out>/results.json (every run's report summary), <out>/summary.md (table), <out>/corpus.json, exit 0 when every
    configuration ran (accuracy is reported, not asserted), 1 on a run error.
Trust boundary:
    Runs only the given local binary with an argument list (no shell, CWE-78); reads only files it wrote.
Security:
    No network; no secrets; outputs go to a new folder (CWE-73). Python standard library only.
Dependencies: Python 3.9+ standard library.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

TOPICS = ["the harbour market", "the old railway", "the river festival", "the weather station", "the city library",
          "the mountain trail", "the glass factory", "the school orchestra", "the ferry service",
          "the botanical garden", "the clock tower", "the fishing fleet"]
VERBS = ["opened", "was repaired", "hosted visitors", "changed its schedule", "received new funding",
         "was inspected", "celebrated an anniversary", "closed for a week"]
MONTHS = ["January", "March", "May", "July", "September", "November"]

# (slice index, fact sentence, question, expected answer). Facts sit early, middle and late in the corpus.
FACTS = [
    (2, "The lighthouse door is painted violet every spring by the keeper, Mara Lind.",
     "What colour is the lighthouse door painted?", "violet"),
    (7, "The secret password for the archive room is copper-otter-nine.",
     "What is the password for the archive room?", "copper-otter-nine"),
    (10, "The bridge over the Elm river was built in 1887 by the engineer Tomas Brel.",
     "In which year was the bridge over the Elm river built?", "1887"),
    (5, "The town's oldest bakery sells a cinnamon loaf called the Sunday Crown.",
     "What is the cinnamon loaf at the oldest bakery called?", "Sunday Crown"),
]
N_SLICES = 12

# SWP-B4 / EXP-SWP-04: the same planted facts asked in other words (low word overlap with the fact sentence).
PARAPHRASED = [
    "Which hue does the person who looks after the beacon tower use on its entrance each year?",
    "What secret phrase unlocks the room where old records are stored?",
    "When was the crossing over the Elm completed?",
    "By what name is the spiced bread from the most ancient bread shop known?",
]

# SWP-B4 / EXP-SWP-03: two-hop questions. Each needs a bridge fact (planted in another slice) plus a target fact.
# (bridge slice, bridge sentence, target slice, target sentence, question, expected answer)
TWO_HOP = [
    (1, "The lighthouse keeper, Mara Lind, was born in the village of Kestrel Bay.",
     9, "Kestrel Bay is famous for its annual kite regatta held every August.",
     "Which event is the birthplace of the lighthouse keeper famous for?", "kite regatta"),
    (3, "The archive room is managed by the clerk Ivo Sand.",
     11, "Ivo Sand keeps a grey cat called Pepper in the archive office.",
     "What is the name of the cat kept by the archive room's manager?", "Pepper"),
]

# name -> CLI options. "incremental" is driven call by call; "oneshot" puts every slice in one cycle.
CONFIGS = {
    "oneshot_full": ["--mode", "full", "--order", "sequential", "--slices-per-cycle", str(N_SLICES)],
    "full_k3": ["--mode", "full", "--order", "sequential", "--slices-per-cycle", "3"],
    "cycles2_k3": ["--mode", "cycles", "--cycles", "2", "--order", "sequential", "--slices-per-cycle", "3"],
    "until_seq_k3": ["--mode", "until-answered", "--order", "sequential", "--slices-per-cycle", "3"],
    "until_ranked_k3": ["--mode", "until-answered", "--order", "ranked", "--slices-per-cycle", "3"],
    "until_ranked_doubling": ["--mode", "until-answered", "--order", "ranked", "--schedule", "doubling",
                              "--slices-per-cycle", "4"],
    "incremental_ranked_k3": ["--mode", "incremental", "--order", "ranked", "--slices-per-cycle", "3"],
}

# SWP-R10: evidence check on with the real MiniLM cross-encoder. The model path is
# NEXUS_EVIDENCE_CHECK_DIR (default: the cached nli-minilm2-l6-h768 folder).
EVIDENCE_DIR = os.environ.get("NEXUS_EVIDENCE_CHECK_DIR", str(Path.home() / ".cache/nexus-real-models/nli-minilm2-l6-h768"))
def with_gate(extra: dict) -> dict:
    """Adds the evidence check to an extras dict; the model directory comes from NEXUS_EVIDENCE_CHECK_DIR."""
    return {**extra, "evidence_check": {"model_dir": EVIDENCE_DIR}}

# 2026-12-07: opt-in extras (sweep_plus.rs). Each name maps to (CLI options, extras JSON).
EXTRA_CONFIGS = {
    "auto_ranked": ([], {"auto": True}),
    "hyde_k3": (["--mode", "until-answered", "--slices-per-cycle", "3"], {"expand": "hyde"}),
    "two_level_k3": (["--mode", "until-answered", "--slices-per-cycle", "3"], {"two_level": {"group": 3}}),
    "votes3_k3": (["--mode", "until-answered", "--order", "ranked", "--slices-per-cycle", "3"],
                  {"votes": {"k": 3, "temperature": 0.7}}),
    "floor06_k3": (["--mode", "until-answered", "--order", "ranked", "--slices-per-cycle", "3"],
                   {"min_confidence": 0.6}),
    "map_merge2_k3": (["--mode", "until-answered", "--order", "ranked", "--slices-per-cycle", "3"],
                      {"parallel": {"shards": 2}}),
    # SWP-R10: evidence check on with the real MiniLM cross-encoder. The model path is
    # NEXUS_EVIDENCE_CHECK_DIR (default: the cached nli-minilm2-l6-h768 folder).
    # SWP-R5 / EXP-SWP-05: the model keeps the state of the slices it has read instead of short notes about them.
    "carry_seq_k3": (["--mode", "until-answered", "--order", "sequential", "--slices-per-cycle", "3", "--carry-state"], {}),
    "carry_ranked_k3": (["--mode", "until-answered", "--order", "ranked", "--slices-per-cycle", "3", "--carry-state"], {}),
    "gate1_k3": (["--mode", "until-answered", "--order", "ranked", "--slices-per-cycle", "3"], with_gate({})),
}
ALL_CONFIGS = list(CONFIGS) + list(EXTRA_CONFIGS)


def corpus(two_hop: bool = False) -> list[dict]:
    """Deterministic corpus: 12 short filler sections, with the facts planted at their slices (and, for the
    two-hop set, the bridge and target facts)."""
    rnd = random.Random(20261130)
    out = []
    for i in range(N_SLICES):
        sents = [f"In {rnd.choice(MONTHS)}, {rnd.choice(TOPICS)} {rnd.choice(VERBS)}." for _ in range(2)]
        text = f"Section {i} is about {rnd.choice(TOPICS)}. " + " ".join(sents)
        for at, fact, _q, _a in FACTS:
            if at == i:
                text += " " + fact
        if two_hop:
            for b_at, b_fact, t_at, t_fact, _q, _a in TWO_HOP:
                if b_at == i:
                    text += " " + b_fact
                if t_at == i:
                    text += " " + t_fact
        out.append({"id": f"s{i:02d}", "text": text})
    return out


def run_cli(binary: str, model: str, question: str, slices: Path, opts: list[str], extra: list[str]) -> dict:
    """Runs one CLI sweep call and returns its parsed JSON output.

    Paths are resolved to absolute form first: on Windows the repo lives on another drive than the
    shell cwd, and a relative path would make CreateProcess fail (CWE-73: no shell, only an argv).
    """
    import os as _os
    def _abs(p: str) -> str:
        return _os.path.abspath(p)
    binary = _abs(binary)
    if not binary.endswith(".exe"):
        # On Windows the linker emits <name>.exe; on Linux the bare name exists too.
        if _os.name == "nt" and not _os.path.exists(binary):
            binary = binary + ".exe"
    model = _abs(model)
    slices = _abs(str(slices))
    cmd = [binary, "sweep", "--model", model, "--question", question, "--slices-json", slices,
           "--no-settings", *opts, *extra]
    # SECURITY: argument list, no shell (CWE-78); bounded run time (CWE-400).
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=6 * 3600)
    if p.returncode != 0:
        raise RuntimeError(f"sweep failed ({p.returncode}): {p.stderr[-800:]}")
    return json.loads(p.stdout)


def correct(report: dict, expected: str) -> bool:
    a = (report.get("answer") or {}).get("text", "")
    return expected.lower() in a.lower()


def questions(which: str) -> list[tuple[str, str]]:
    """(question, expected) pairs of a question set."""
    if which == "paraphrase":
        return [(q, f[3]) for q, f in zip(PARAPHRASED, FACTS)]
    if which == "twohop":
        return [(t[4], t[5]) for t in TWO_HOP]
    return [(f[2], f[3]) for f in FACTS]


def report_of(d: dict) -> dict:
    """Normalises a CLI output to a single report shape (a map-merge result becomes one merged report)."""
    if "report" in d:
        return d["report"]
    mm = d["map_merge"]
    cycles = [c for s in mm["shards"] for c in s["report"]["cycles"]]
    visited = sum(s["report"]["slices_visited"] for s in mm["shards"])
    total = sum(s["report"]["slices_total"] for s in mm["shards"])
    return {"status": "answered" if mm["answer"] else "exhausted", "answer": mm["answer"],
            "unverified_candidate": None, "cycles": cycles, "coverage": visited / max(total, 1),
            "prompt_tokens_total": mm["prompt_tokens_total"], "generated_tokens_total": mm["generated_tokens_total"]}


def write_standard_metrics(path: Path, rows: list, configs: list) -> None:
    """BENCH-4: per configuration, the standard metrics file (scripts/bench_metrics.py), next to results.json."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "bench_metrics", Path(__file__).resolve().parents[3] / "scripts" / "bench_metrics.py")
    bm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bm)
    m = bm.BenchMetrics("sweep-bench")
    for name in configs:
        rs = [x for x in rows if x["config"] == name]
        if not rs:
            continue
        ctx = f"{name}, {len(rs)} questions"
        m.push("correct_ratio", sum(x["correct"] for x in rs) / len(rs), "", ctx)
        m.push("tokens_in", sum(x["prompt_tokens"] for x in rs) / len(rs), "tokens", ctx + ", mean")
        m.push("tokens_out", sum(x["generated_tokens"] for x in rs) / len(rs), "tokens", ctx + ", mean")
        m.push("cycles", sum(x["cycles"] for x in rs) / len(rs), "", ctx + ", mean")
        m.push("wall_s", sum(x["wall_s"] for x in rs) / len(rs), "s", ctx + ", mean per question")
    m.write_new(str(path))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("binary")
    ap.add_argument("model")
    ap.add_argument("--out", required=True)
    ap.add_argument("--questions", type=int, default=0, help="first N questions of the set (0 = all)")
    ap.add_argument("--configs", default=",".join(CONFIGS))
    ap.add_argument("--set", default="planted", choices=["planted", "paraphrase", "twohop"])
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=False)  # SECURITY: new folder only (CWE-73)
    cpath = out / "corpus.json"
    cpath.write_text(json.dumps(corpus(a.set == "twohop"), indent=1), encoding="utf-8")
    qs = questions(a.set)
    if a.questions:
        qs = qs[: a.questions]
    for name in a.configs.split(","):
        if name not in CONFIGS and name not in EXTRA_CONFIGS:
            raise SystemExit(f"unknown configuration {name}")
    rows = []
    for q, exp in qs:
        for name in a.configs.split(","):
            extra_args: list[str] = []
            if name in EXTRA_CONFIGS:
                opts, extras = EXTRA_CONFIGS[name]
                xpath = out / f"extras-{name}.json"
                if not xpath.exists():
                    xpath.write_text(json.dumps(extras), encoding="utf-8")
                extra_args = ["--extras", str(xpath)]
            else:
                opts = CONFIGS[name]
            t0 = time.time()
            cycles = []
            prompt_tokens = generated = 0
            if name.startswith("incremental"):
                # One call per turn: resume from the saved state until answered or exhausted (at most 12 calls).
                state_in = None
                for turn in range(N_SLICES):
                    st_out = out / f"state-{len(rows)}-{turn}.json"
                    extra = ["--state-out", str(st_out)] + (["--state", str(state_in)] if state_in else [])
                    d = run_cli(a.binary, a.model, q, cpath, opts, extra)
                    r = d["report"]
                    cycles += r["cycles"]
                    prompt_tokens += r["prompt_tokens_total"]
                    generated += r["generated_tokens_total"]
                    state_in = st_out
                    if r["status"] != "in_progress":
                        break
            else:
                d = run_cli(a.binary, a.model, q, cpath, opts, extra_args)
                r = report_of(d)
                cycles = r["cycles"]
                prompt_tokens, generated = r["prompt_tokens_total"], r["generated_tokens_total"]
            row = {
                "set": a.set, "question": q, "expected": exp, "config": name, "status": r["status"],
                "answer": (r.get("answer") or {}).get("text"), "grounded_slice": (r.get("answer") or {}).get("slice_id"),
                "correct": correct(r, exp), "unverified_candidate": r.get("unverified_candidate"),
                "cycles": len(cycles), "coverage": r["coverage"], "prompt_tokens": prompt_tokens,
                "generated_tokens": generated, "wall_s": round(time.time() - t0, 1),
                "model_ms": round(sum(c["ms"] for c in cycles)),
                "outcomes": [c["outcome"] for c in cycles],
            }
            # SWP-R10: when the gate ran, carry the evidence snapshot into the row so a summary or a
            # report shows what the gate saw (the cycle files already hold the full cycles).
            ev = next((c.get("evidence") for c in cycles if c.get("evidence")), None)
            if ev is not None:
                row["evidence"] = ev
            rows.append(row)
            # Keep every cycle's raw reply so ungrounded or wrong answers can be analysed later.
            (out / f"cycles-{len(rows) - 1:03d}-{name}.json").write_text(json.dumps(cycles, indent=1), encoding="utf-8")
            print(json.dumps(row), flush=True)
            (out / "results.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
    # Summary per configuration. SWP-R10: a column counting rows whose cited slice the gate rejected;
    # rows whose config ran without the gate show "-", so the column is honest about which runs used it.
    lines = ["| config | correct | stopped wrong | mean cycles | mean prompt tokens | mean model s | rejected evidence |",
             "|---|---|---|---|---|---|---|"]
    for name in a.configs.split(","):
        rs = [x for x in rows if x["config"] == name]
        if not rs:
            continue
        wrong_stop = sum(1 for x in rs if x["status"] == "answered" and not x["correct"])
        rejected = sum(1 for x in rs if x.get("evidence") and not x["evidence"].get("accepted"))
        rejected_col = f"{rejected}/{len(rs)}" if any(x.get("evidence") for x in rs) else "-"
        lines.append(f"| {name} | {sum(x['correct'] for x in rs)}/{len(rs)} | {wrong_stop} | "
                     f"{sum(x['cycles'] for x in rs)/len(rs):.1f} | {sum(x['prompt_tokens'] for x in rs)/len(rs):.0f} | "
                     f"{sum(x['model_ms'] for x in rs)/len(rs)/1000:.0f} | {rejected_col} |")
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    write_standard_metrics(out / "metrics.json", rows, a.configs.split(","))
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
