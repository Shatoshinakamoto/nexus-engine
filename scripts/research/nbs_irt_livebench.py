#!/usr/bin/env python3
"""scripts/research/nbs_irt_livebench.py -- real-data check helper for the IRT fitter and the Quick items.

Purpose (plan row NBS-14): turns LiveBench's public per-question judgments (Hugging Face dataset `livebench/model_judgment`, one
parquet file, pinned by commit and SHA-256 in scripts/real/nbs_irt_real.sh) into unsigned nexus-bench result
records, so the real `nexus-bench irt fit / select / estimate` commands can be checked on many real models:
fit on a training share of models, choose Quick items, then estimate the held-out models' full scores from the
Quick items only and compare with their real full scores (the tinyBenchmarks-style check, plan section 6.3).

Subcommands:
    convert PARQUET OUT --category C --benchmark ID --train N
        writes OUT/train/<n>.json (full-set records), OUT/truth.json (held-out models' full item scores) and
        OUT/meta.json (item order digest). Only models that answered every question of the category are used;
        models are split by SHA-256 of their name (deterministic, not by name order).
    quick SELECTION OUT
        writes OUT/quick/<n>.json: each held-out model's record of only the selected items, with the
        selection's seed (as a Quick run of `nbs_adapters.py run --selection` would produce).
    report ESTIMATES_DIR OUT SELECTION
        compares estimates with the truth and with two baselines (plain mean of the Quick items; mean of the same
        number of items chosen at random with a fixed seed), prints JSON.

Inputs / trust boundaries: the parquet file is downloaded data (UNTRUSTED): read with pyarrow only (no pickle,
no code), every field type-checked, sizes capped. Outputs are UNSIGNED test records labelled as such in
`model_name`; they are signed with a throw-away key in a temp folder and never published or scored as real
results.
Security: CWE-502 (no pickle: the dataset's parquet is plain columns), CWE-20 (type and range checks, scores
clamped to 0..1), CWE-400 (row and size caps), CWE-22 (output names are counters, never dataset text).
Dependencies: Python standard library + pyarrow (only for reading the parquet file; installed by the gate script
into a temporary virtual environment at a pinned version).
"""

import argparse
import hashlib
import json
import random
import sys
from pathlib import Path

MAX_ROWS = 2_000_000
MAX_BYTES = 64 * 1024 * 1024


def die(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def cid_of(name: str) -> str:
    """A CIDv1 (raw codec, sha2-256) naming the model: a stable, valid model key for test records."""
    import base64
    raw = bytes([0x01, 0x55, 0x12, 0x20]) + hashlib.sha256(name.encode()).digest()
    return "b" + base64.b32encode(raw).decode().lower().rstrip("=")


def record(model: str, bench: str, data: str, scores: list, seed: int) -> dict:
    micro = [int(round(min(1.0, max(0.0, s)) * 1_000_000)) for s in scores]
    return {"format": "nexus-bench-result-v1", "model_cid": cid_of(model),
            "model_name": "TEST livebench " + model[:150], "benchmark": bench, "benchmark_version": "livebench-test",
            "data_sha256": data,
            "config": {"shots": 0, "chain_of_thought": False, "tools": False, "thinking": "off",
                       "temperature_milli": 0, "seed": seed, "harness": "livebench-import-test",
                       "harness_version": "1"},
            "value_micro": int(round(sum(micro) / len(micro))), "n_items": len(micro),
            "item_scores_micro": micro, "hardware": "unknown", "created_at": ""}


def cmd_convert(a) -> int:
    import pyarrow.parquet as pq  # noqa: PLC0415 -- only this subcommand needs it
    p = Path(a.parquet)
    if p.stat().st_size > MAX_BYTES:
        die("too_large")
    rows = pq.read_table(p, columns=["question_id", "model", "score", "category"]).to_pylist()
    if len(rows) > MAX_ROWS:
        die("too_many_rows")
    per = {}
    qids = set()
    for r in rows:
        if r.get("category") != a.category:
            continue
        q, m, s = r.get("question_id"), r.get("model"), r.get("score")
        if not (isinstance(q, str) and isinstance(m, str) and isinstance(s, (int, float)) and 0 < len(m) <= 200
                and 0 < len(q) <= 200):
            die("bad_row")
        qids.add(q)
        per.setdefault(m, {})[q] = float(s)
    order = sorted(qids)
    data = hashlib.sha256("\n".join(order).encode()).hexdigest()
    full = sorted((m for m in per if len(per[m]) == len(order)), key=lambda m: hashlib.sha256(m.encode()).digest())
    if len(full) <= a.train:
        die("not_enough_models")
    out = Path(a.out)
    (out / "train").mkdir(parents=True)
    for n, m in enumerate(full[: a.train]):
        rec = record(m, a.benchmark, data, [per[m][q] for q in order], 0)
        (out / "train" / f"{n:04d}.json").write_text(json.dumps(rec), newline="\n")
    truth = {cid_of(m): [per[m][q] for q in order] for m in full[a.train:]}
    names = {cid_of(m): m for m in full[a.train:]}
    (out / "truth.json").write_text(json.dumps({"benchmark": a.benchmark, "data_sha256": data, "truth": truth,
                                                 "names": names}), newline="\n")
    (out / "meta.json").write_text(json.dumps({"category": a.category, "questions": len(order),
                                                "models_complete": len(full), "train": a.train,
                                                "held_out": len(full) - a.train, "data_sha256": data}), newline="\n")
    print(json.dumps({"questions": len(order), "train": a.train, "held_out": len(full) - a.train}))
    return 0


def cmd_quick(a) -> int:
    sel = json.loads(Path(a.selection).read_text())
    out = Path(a.out)
    t = json.loads((out / "truth.json").read_text())
    if sel["base"]["data_sha256"] != t["data_sha256"]:
        die("selection_is_for_another_set")
    (out / "quick").mkdir()
    for n, (cid, ys) in enumerate(sorted(t["truth"].items())):
        rec = record(t["names"][cid], t["benchmark"], t["data_sha256"], [ys[i] for i in sel["indices"]], sel["seed"])
        (out / "quick" / f"{n:04d}.json").write_text(json.dumps(rec), newline="\n")
    return 0


def cmd_report(a) -> int:
    out = Path(a.out)
    t = json.loads((out / "truth.json").read_text())
    sel = json.loads(Path(a.selection).read_text())
    k = len(sel["indices"])
    rnd = random.Random(20261222)  # fixed seed: a reproducible baseline, not a secret
    errs = {"irt": [], "quick_mean": [], "random_items": []}
    for f in sorted(Path(a.estimates).glob("*.json")):
        e = json.loads(f.read_text())
        ys = t["truth"][e["model"]]
        truth = sum(ys) / len(ys)
        errs["irt"].append(abs(e["estimate"]["full_score"] - truth))
        errs["quick_mean"].append(abs(e["estimate"]["quick_mean"] - truth))
        pick = rnd.sample(range(len(ys)), k)
        errs["random_items"].append(abs(sum(ys[i] for i in pick) / k - truth))
    res = {key: {"mean_abs_error": round(sum(v) / len(v), 4), "max_abs_error": round(max(v), 4)}
           for key, v in errs.items()}
    res["models"] = len(errs["irt"])
    res["items_quick"] = k
    res["items_full"] = sel["base"]["n_items"]
    print(json.dumps(res, indent=1))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sp = ap.add_subparsers(dest="cmd", required=True)
    c = sp.add_parser("convert")
    c.add_argument("parquet")
    c.add_argument("out")
    c.add_argument("--category", required=True)
    c.add_argument("--benchmark", required=True)
    c.add_argument("--train", type=int, required=True)
    q = sp.add_parser("quick")
    q.add_argument("selection")
    q.add_argument("out")
    r = sp.add_parser("report")
    r.add_argument("estimates")
    r.add_argument("out")
    r.add_argument("selection")
    a = ap.parse_args(argv)
    return {"convert": cmd_convert, "quick": cmd_quick, "report": cmd_report}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
