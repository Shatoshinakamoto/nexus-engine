#!/usr/bin/env python3
"""scripts/real/media_plan_cells.py -- measures real picture jobs and fits the media job planner's law (LTX-E1..E5,
LTX-E28..E30).

Purpose: the media job planner (crates/nexus-runtime/src/media_plan.rs) predicts peak memory and time from a law
that must come from measured runs, never from a guess. This developer tool has two commands:

  run   starts the probe (crates/nexus-runtime/examples/media_plan_probe.rs) once per cell of a grid (picture size,
        steps, decoder, attention kernel), each in its own process so every peak is clean, and appends one JSON
        line per cell.
  fit   reads those lines, fits the law (memory by latent cells and by pixels, seconds per stage; for cells run
        with sliced attention their own working-memory and step-time curves; what each decoder's weights hold
        and how far memory rises while one loads), checks it on the cells it was NOT fitted to, and prints the
        numbers as JSON and as the Rust constant for media_plan.rs.

Where it fits: repository tooling for measurements, next to the other scripts in scripts/real/. Not shipped, not
read by any crate. Manual: docs/commands/media-plan-cells.md. Plan: docs/roadmap/LTX-CONCEPTS-PLAN.md.

Inputs / trust boundary: command-line arguments from the developer; the probe's output (one JSON line of numbers
from our own binary, still parsed strictly); the cells file given to `fit` (treated as untrusted data: size-capped,
parsed as JSON, every field type-checked). Outputs: a JSON-lines file of cells; a report on stdout.

Security controls:
- No shell: the probe is started with an argument list (CWE-78); the decoder and the attention kernel are passed
  as fixed allow-listed environment values, sizes and steps are integers checked against the engine's limits
  (CWE-20, NIST SP 800-53 SI-10).
- Every probe run has a time limit and the grid is bounded (CWE-400). A killed or failed probe is recorded as a
  failed cell, not hidden: a job the machine could not run is a result.
- The cells file is size-capped and each line is validated before use (CWE-20, CWE-502: JSON only).
- CPU only. The probe never creates a GPU device (owner GPU rule, docs/security/gpu-safety-rules.md).
- Output holds numbers only: no prompt, no path, no user or host name (CWE-200, CWE-532).

Dependencies: Python 3.9+ standard library. No third-party package.

Exit codes: 0 done; 1 a probe run failed in a way that is not a measurement (bad binary, bad model folder);
2 bad arguments or bad cells file.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import subprocess
import sys
from typing import Dict, List, Optional, Sequence, Tuple

# The engine's own limits (image_diffusion_candle.rs): sides are multiples of 64 inside 64..=768, steps 1..=8.
MIN_SIDE, MAX_SIDE, SIDE_STEP, MAX_STEPS = 64, 768, 64, 8
DECODERS = ("banded", "full", "tiny")
# LTX-E29: the attention kernel of a cell; "whole" is the engine default and what a cell without the field means.
ATTENTIONS = ("whole", "sliced")
# SECURITY: resource limits (CWE-400).
MAX_CELLS_FILE_BYTES = 4 * 1024 * 1024
MAX_GRID = 64
DEFAULT_TIMEOUT_S = 1800

# (width, height, steps, decoder, role) or, with the attention kernel named, (..., role, attention). "fit" cells
# shape the law; "check" cells are held out to test it.
Shape = Tuple  # 5 or 6 fields, see above
GRID_DEFAULT: List[Tuple[int, int, int, str, str]] = (
    [(s, s, 2, "banded", "fit") for s in (128, 256, 384, 512, 640, 768)]
    + [(s, s, 1, "full", "fit") for s in (256, 384, 512, 640, 768)]
    + [(s, s, 1, "tiny", "fit") for s in (256, 384, 512, 640, 768)]
    + [(512, 768, 2, "banded", "check"), (768, 512, 2, "banded", "check"), (256, 768, 2, "banded", "check"),
       (640, 384, 2, "banded", "check"), (384, 384, 4, "banded", "check"), (512, 512, 4, "banded", "check"),
       (512, 512, 1, "banded", "check"), (448, 448, 2, "banded", "check"), (576, 704, 1, "full", "check"),
       (704, 576, 1, "tiny", "check")]
)
GRID_QUICK: List[Tuple[int, int, int, str, str]] = [
    (128, 128, 2, "banded", "fit"), (256, 256, 2, "banded", "fit"), (384, 384, 2, "banded", "fit"),
    (256, 256, 1, "full", "fit"), (384, 384, 1, "full", "fit"), (256, 256, 1, "tiny", "fit"),
    (384, 384, 1, "tiny", "fit"), (256, 384, 2, "banded", "check"),
]
# LTX-E29: the sliced-attention cells (their own working-memory and step-time curves).
GRID_SLICED: List[Shape] = (
    [(s, s, 2, "banded", "fit", "sliced") for s in (128, 256, 384, 512, 640, 768)]
    + [(512, 768, 2, "banded", "check", "sliced"), (768, 512, 2, "banded", "check", "sliced"),
       (384, 384, 4, "banded", "check", "sliced"), (640, 384, 2, "banded", "check", "sliced"),
       (768, 768, 1, "full", "check", "sliced")]
)
GRIDS = {"default": GRID_DEFAULT, "quick": GRID_QUICK, "sliced": GRID_SLICED}

NUMBER_FIELDS = ("load_s", "first_s", "decode_s", "total_s", "avail_before")
OPTIONAL_FIELDS = ("step_s", "resident", "peak_load", "peak_denoise", "peak_decode", "decoder_bytes",
                   "decoder_load_extra")


def attention_of(shape_or_cell: object) -> str:
    """The attention kernel of a grid shape (6th field) or of a cell record (`attention`); default "whole"."""
    if isinstance(shape_or_cell, dict):
        return shape_or_cell.get("attention") or "whole"
    return shape_or_cell[5] if len(shape_or_cell) > 5 else "whole"


def valid_shape(width: int, height: int, steps: int, decoder: str) -> bool:
    """True when the cell is inside the engine's limits (CWE-20)."""
    sides_ok = all(isinstance(v, int) and MIN_SIDE <= v <= MAX_SIDE and v % SIDE_STEP == 0 for v in (width, height))
    return sides_ok and isinstance(steps, int) and 1 <= steps <= MAX_STEPS and decoder in DECODERS


def check_cell(cell: object) -> Optional[dict]:
    """Return `cell` when it is a well-formed probe line or failed-cell record, else None.

    Security: the file may have been edited or come from another machine, so every field is type-checked and
    range-checked before the numbers are used (CWE-20).
    """
    if not isinstance(cell, dict):
        return None
    if not valid_shape(cell.get("width"), cell.get("height"), cell.get("steps"), cell.get("decode")):
        return None
    if cell.get("role") not in ("fit", "check"):
        return None
    # SECURITY: allow-list; a cell from before LTX-E29 has no such field and means the whole kernel (CWE-20).
    if cell.get("attention", "whole") not in ATTENTIONS:
        return None
    if cell.get("failed") is True:
        return cell
    for key in NUMBER_FIELDS:
        v = cell.get(key)
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0:
            return None
    for key in OPTIONAL_FIELDS:
        v = cell.get(key)
        if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0):
            return None
    return cell


def parse_cell(text: str) -> Shape:
    """Parse `W,H,STEPS,DECODER,ROLE[,ATTENTION]` into a cell; raises ValueError outside the engine's limits.

    Security: the text is split into exactly five or six parts, the numbers are parsed as integers and the names
    must be on fixed allow-lists before anything is run (CWE-20).
    """
    parts = text.split(",")
    if len(parts) not in (5, 6) or not all(p.isdigit() and len(p) <= 4 for p in parts[:3]):
        raise ValueError("--cell is W,H,STEPS,DECODER,ROLE[,ATTENTION]")
    width, height, steps = (int(p) for p in parts[:3])
    if not valid_shape(width, height, steps, parts[3]) or parts[4] not in ("fit", "check"):
        raise ValueError("--cell is outside the engine's limits")
    if len(parts) == 6 and parts[5] not in ATTENTIONS:
        raise ValueError("--cell attention is whole or sliced")
    return (width, height, steps, parts[3], parts[4]) + tuple(parts[5:])


def run_probe(probe: str, sd_dir: str, shape: Shape, timeout_s: int) -> dict:
    """Run the probe for one cell in its own process and return the cell record.

    Parameters: probe (str) path of the built `media_plan_probe`; sd_dir (str) the SD-Turbo folder; shape
    (width, height, steps, decoder, role[, attention]); timeout_s (int) time limit. Returns the probe's JSON line
    plus `role`, or a failed-cell record `{..., "failed": true, "exit": code}` when the process was killed, timed
    out or exited non-zero after starting the job (for example the operating system's out-of-memory kill).
    Security: argument list, no shell (CWE-78); the decoder and the attention kernel reach the probe only as fixed
    allow-listed strings, and whatever the caller's environment says about them is removed first.
    """
    width, height, steps, decoder, role = shape[:5]
    attention = attention_of(shape)
    env = dict(os.environ)
    env.pop("NEXUS_SD_DECODE", None)
    env.pop("NEXUS_SD_ATTENTION", None)
    if decoder != "banded":
        env["NEXUS_SD_DECODE"] = decoder
    if attention != "whole":
        env["NEXUS_SD_ATTENTION"] = attention
    base = {"engine": "sd-turbo", "width": width, "height": height, "steps": steps, "decode": decoder, "role": role}
    if attention != "whole":
        base["attention"] = attention
    try:
        done = subprocess.run([probe, sd_dir, str(width), str(height), str(steps)], env=env, capture_output=True,
                              timeout=timeout_s, check=False)
    except subprocess.TimeoutExpired:
        return dict(base, failed=True, exit="timeout")
    if done.returncode != 0:
        return dict(base, failed=True, exit=done.returncode)
    lines = [ln for ln in done.stdout.decode("utf-8", "replace").splitlines() if ln.startswith("{")]
    try:
        cell = json.loads(lines[-1])
    except (IndexError, ValueError):
        return dict(base, failed=True, exit="no-output")
    if not isinstance(cell, dict):
        return dict(base, failed=True, exit="no-output")
    cell["role"] = role
    if cell.get("decode") != decoder:
        # The engine fell back to another decoder (for example the tiny decoder is not installed): not this cell.
        return dict(base, failed=True, exit="decoder-mismatch")
    if cell.get("attention", "whole") != attention:
        # An older probe, or an engine that cannot slice: the picture was not made the way the cell says.
        return dict(base, failed=True, exit="attention-mismatch")
    return cell if check_cell(cell) else dict(base, failed=True, exit="bad-output")


def lstsq(xs: Sequence[float], ys: Sequence[float], powers: Sequence[int]) -> List[float]:
    """Least-squares fit of `sum(c[k] * x**k for k in powers)` through the points; returns [c0, c1, c2].

    `powers` names the terms to use, for example (0, 1, 2) for a full quadratic or (1, 2) for a curve through the
    origin; the other coefficients are zero. x is scaled by its largest value so the small normal-equation system
    stays well conditioned. Raises ValueError when the points do not determine the curve.
    """
    scale = max(xs) or 1.0
    n = len(powers)
    rows = [[(x / scale) ** k for k in powers] for x in xs]
    ata = [[sum(r[i] * r[j] for r in rows) for j in range(n)] for i in range(n)]
    aty = [sum(r[i] * y for r, y in zip(rows, ys)) for i in range(n)]
    # Gauss elimination with partial pivoting on an n x n system (n <= 3).
    for col in range(n):
        pivot = max(range(col, n), key=lambda r: abs(ata[r][col]))
        if abs(ata[pivot][col]) < 1e-12:
            raise ValueError("not enough different sizes to fit")
        ata[col], ata[pivot] = ata[pivot], ata[col]
        aty[col], aty[pivot] = aty[pivot], aty[col]
        for r in range(col + 1, n):
            f = ata[r][col] / ata[col][col]
            aty[r] -= f * aty[col]
            for c in range(col, n):
                ata[r][c] -= f * ata[col][c]
    coef = [0.0] * n
    for i in reversed(range(n)):
        coef[i] = (aty[i] - sum(ata[i][j] * coef[j] for j in range(i + 1, n))) / ata[i][i]
    out = [0.0, 0.0, 0.0]
    for k, c in zip(powers, coef):
        out[k] = c / (scale ** k)
    return out


def fit_curve(points: Sequence[Tuple[float, float]]) -> List[float]:
    """A curve with no negative coefficient, so it never falls as x grows and is never negative.

    The planner needs "larger job, never a smaller need". The shapes are tried from the richest to the simplest
    and the first one whose coefficients are all non-negative is taken: quadratic, line, quadratic through the
    origin, line through the origin, and last a constant at the largest value seen (the safe side).
    """
    xs, ys = [p[0] for p in points], [p[1] for p in points]
    sizes = len(set(xs))
    if sizes >= 2:
        try:
            # A cost that falls as the job grows is not something any of the shapes below may describe: a curve
            # through the origin would then sit far below the small sizes. Take the largest value seen instead.
            if lstsq(xs, ys, (0, 1))[1] <= 0:
                return [max(ys), 0.0, 0.0]
        except ValueError:
            pass
    for powers, needed in (((0, 1, 2), 3), ((0, 1), 2), ((1, 2), 2), ((1,), 1)):
        if sizes < needed:
            continue
        try:
            c = lstsq(xs, ys, powers)
        except ValueError:
            continue
        if all(v >= 0 for v in c) and any(c[1:]):
            return c
    return [max(ys), 0.0, 0.0]


def at(c: Sequence[float], x: float) -> float:
    """Value of the curve at x, never below zero (the same rule as `Poly2::at`)."""
    return max(0.0, c[0] + c[1] * x + c[2] * x * x)


def fit_law(cells: Sequence[dict]) -> dict:
    """Fit the law to the "fit" cells and test it on the "check" cells. Returns a report dictionary.

    Cells run with the whole attention kernel shape the main curves, exactly as before LTX-E29. Cells run with
    sliced attention shape only the two curves that kernel changes (denoise working memory, seconds per step);
    they are left out of `law["sliced"]` when fewer than two sizes were measured. The decoder numbers
    (`decoder_bytes`, `decoder_load_bytes`) are medians over every cell that reports them.
    """
    good = [c for c in cells if not c.get("failed")]
    cut = [c for c in good if attention_of(c) == "sliced"]
    train = [c for c in good if c["role"] == "fit" and attention_of(c) == "whole"]
    if not train:
        raise ValueError("no finished fit cells")
    lat = lambda c: (c["width"] // 8) * (c["height"] // 8)  # noqa: E731  latent cells
    pix = lambda c: c["width"] * c["height"]  # noqa: E731
    have_mem = [c for c in train if c.get("resident") and c.get("peak_denoise") and c.get("peak_decode")]
    if not have_mem:
        raise ValueError("the cells carry no memory readings (the probe reports them on Linux only)")
    load_peak = max(c["peak_load"] for c in good if c.get("peak_load") and c.get("resident"))
    # Each decoder keeps different parts loaded, so the resident size is taken per decoder; the working memory of
    # the denoise stage (above that size) does not depend on the decoder and is fitted over all cells.
    law: Dict[str, object] = {
        "resident_bytes": {}, "load_peak_bytes": int(load_peak),
        "denoise_extra": fit_curve([(lat(c), max(0.0, c["peak_denoise"] - c["resident"])) for c in have_mem]),
        "decode_extra": {}, "decode_s": {},
        "load_s": statistics.median(c["load_s"] for c in train),
    }
    multi = [c for c in train if c.get("step_s")]
    if not multi:
        raise ValueError("no fit cell with two or more steps")
    law["step_s"] = fit_curve([(lat(c), c["step_s"]) for c in multi])
    law["encode_s"] = statistics.median(max(0.0, c["first_s"] - c["step_s"]) for c in multi)
    law["decoder_bytes"], law["decoder_load_bytes"] = {}, {}
    for d in DECODERS:
        of = [c for c in have_mem if c["decode"] == d]
        if of:
            law["resident_bytes"][d] = int(statistics.median(c["resident"] for c in of))
            law["decode_extra"][d] = fit_curve([(pix(c), max(0.0, c["peak_decode"] - c["resident"])) for c in of])
            law["decode_s"][d] = fit_curve([(pix(c), c["decode_s"]) for c in of])
        # LTX-E30: what the decoder's weights hold, and the rise above the loaded engine while it loads. The
        # rise is only exact where the probe could reset the peak before the decoder loaded (`peak_scope`
        # "stage", Linux); elsewhere it would include the engine's own load peak and is left out.
        held = [c["decoder_bytes"] for c in good if c["decode"] == d and c.get("decoder_bytes") is not None]
        rise = [c["decoder_load_extra"] for c in good if c["decode"] == d
                and c.get("decoder_load_extra") is not None and c.get("peak_scope", "stage") == "stage"]
        if held:
            law["decoder_bytes"][d] = int(statistics.median(held))
        if rise:
            law["decoder_load_bytes"][d] = int(statistics.median(rise))
    # LTX-E29: the two curves sliced attention changes, from the sliced cells alone.
    cut_fit = [c for c in cut if c["role"] == "fit" and c.get("resident") and c.get("peak_denoise")]
    cut_steps = [c for c in cut_fit if c.get("step_s")]
    if len({lat(c) for c in cut_fit}) >= 2 and len({lat(c) for c in cut_steps}) >= 2:
        law["sliced"] = {
            "denoise_extra": fit_curve([(lat(c), max(0.0, c["peak_denoise"] - c["resident"])) for c in cut_fit]),
            "step_s": fit_curve([(lat(c), c["step_s"]) for c in cut_steps]),
        }

    def curves(c: dict) -> Tuple[Sequence[float], Sequence[float]]:
        """(denoise working memory, seconds per step) for the cell's attention kernel."""
        if attention_of(c) == "sliced" and "sliced" in law:
            return law["sliced"]["denoise_extra"], law["sliced"]["step_s"]
        return law["denoise_extra"], law["step_s"]

    def need(c: dict) -> float:
        extra = max(at(curves(c)[0], lat(c)), at(law["decode_extra"][c["decode"]], pix(c)))
        return law["resident_bytes"][c["decode"]] + extra

    def seconds(c: dict) -> float:
        return law["encode_s"] + c["steps"] * at(curves(c)[1], lat(c)) + at(law["decode_s"][c["decode"]], pix(c))

    rows, worst_under = [], 0.0
    for c in good:
        if c["decode"] not in law["decode_extra"] or not c.get("peak_denoise"):
            continue
        real_peak = max(c["peak_denoise"], c["peak_decode"])
        real_s = c["first_s"] + (c["steps"] - 1) * (c.get("step_s") or 0.0) + c["decode_s"]
        mem_err, time_err = need(c) / real_peak - 1.0, seconds(c) / real_s - 1.0
        worst_under = max(worst_under, -mem_err)
        if attention_of(c) == "sliced" and "sliced" not in law:
            continue
        rows.append({"width": c["width"], "height": c["height"], "steps": c["steps"], "decode": c["decode"],
                     "attention": attention_of(c),
                     "role": c["role"], "peak_gib": round(real_peak / 2**30, 3), "law_gib": round(need(c) / 2**30, 3),
                     "mem_err_pct": round(100 * mem_err, 1), "seconds": round(real_s, 1),
                     "law_seconds": round(seconds(c), 1), "time_err_pct": round(100 * time_err, 1)})
    # The margin covers the worst under-prediction that was seen, plus 3 points, and is never below 5 %.
    law["margin"] = round(max(0.05, worst_under + 0.03), 3)

    def mean_abs(role: str, key: str) -> Optional[float]:
        vals = [abs(r[key]) for r in rows if r["role"] == role]
        return round(statistics.fmean(vals), 1) if vals else None

    return {"law": law, "cells": rows, "failed_cells": [c for c in cells if c.get("failed")],
            "fit_cells": len([r for r in rows if r["role"] == "fit"]),
            "check_cells": len([r for r in rows if r["role"] == "check"]),
            "mem_mean_abs_err_pct": {"fit": mean_abs("fit", "mem_err_pct"), "check": mean_abs("check", "mem_err_pct")},
            "time_mean_abs_err_pct": {"fit": mean_abs("fit", "time_err_pct"),
                                      "check": mean_abs("check", "time_err_pct")},
            "worst_under_prediction_pct": round(100 * worst_under, 1)}


def rust_constant(law: dict, source: str) -> str:
    """The law as the `SD_TURBO_LAW` constant of media_plan.rs."""
    def poly(c: Sequence[float]) -> str:
        return "Poly2 {\n        c0: %r,\n        c1: %r,\n        c2: %r,\n    }" % (float(c[0]), float(c[1]), float(c[2]))

    def three(table: dict) -> str:
        zero = [0.0, 0.0, 0.0]
        inner = ",\n        ".join(poly(table.get(d, zero)).replace("\n    ", "\n        ") for d in ("full", "banded", "tiny"))
        return "[\n        %s,\n    ]" % inner

    def numbers(table: dict) -> str:
        return ", ".join(str(table.get(d, 0)) for d in ("full", "banded", "tiny"))

    resident = numbers(law["resident_bytes"])
    cut = law.get("sliced")
    sliced = "None" if not cut else (
        "Some(SlicedLaw {\n        denoise_extra: %s,\n        step_s: %s,\n    })"
        % (poly(cut["denoise_extra"]).replace("\n    ", "\n        "), poly(cut["step_s"]).replace("\n    ", "\n        ")))
    return ("pub const SD_TURBO_LAW: Law = Law {\n"
            f"    resident_bytes: [{resident}],\n    load_peak_bytes: {law['load_peak_bytes']},\n"
            f"    denoise_extra: {poly(law['denoise_extra'])},\n    decode_extra: {three(law['decode_extra'])},\n"
            f"    decoder_bytes: [{numbers(law.get('decoder_bytes', {}))}],\n"
            f"    decoder_load_bytes: [{numbers(law.get('decoder_load_bytes', {}))}],\n    sliced: {sliced},\n"
            f"    margin: {law['margin']!r},\n    load_s: {round(law['load_s'], 3)!r},\n"
            f"    encode_s: {round(law['encode_s'], 3)!r},\n    step_s: {poly(law['step_s'])},\n"
            f"    decode_s: {three(law['decode_s'])},\n    source: {json.dumps(source)},\n}};\n")


def read_cells(path: str) -> List[dict]:
    """Read and validate a cells file; raises ValueError on a bad file (CWE-20, CWE-400)."""
    if os.path.getsize(path) > MAX_CELLS_FILE_BYTES:
        raise ValueError("cells file too large")
    cells = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            cell = check_cell(json.loads(line))
            if cell is None:
                raise ValueError("a line of the cells file is not a valid cell")
            cells.append(cell)
    return cells


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Command line entry point; see the module text."""
    parser = argparse.ArgumentParser(prog="media_plan_cells.py", description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="measure a grid of real picture jobs with the probe")
    run.add_argument("--probe", required=True, help="path of the built media_plan_probe example")
    run.add_argument("--sd-dir", required=True, help="the SD-Turbo folder (installed under its licence opt-in)")
    run.add_argument("--out", required=True, help="JSON-lines file to append the cells to")
    run.add_argument("--grid", choices=sorted(GRIDS), default="default", help="which grid to run (default: default)")
    run.add_argument("--cell", action="append", default=[], metavar="W,H,STEPS,DECODER,ROLE[,ATTENTION]",
                     help="run this cell instead of a grid (repeatable), for example 512,512,2,banded,fit or "
                          "768,768,1,banded,check,sliced (attention is whole or sliced; default whole)")
    run.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_S, help="seconds allowed per cell (default 1800)")
    fit = sub.add_parser("fit", help="fit the law to a cells file and test it on the held-out cells")
    fit.add_argument("--cells", required=True, help="JSON-lines file written by `run`")
    fit.add_argument("--source", default="", help="text for the law's `source` field (for example the run id)")
    fit.add_argument("--rust", action="store_true", help="also print the Rust constant for media_plan.rs")
    args = parser.parse_args(argv)

    if args.cmd == "run":
        if not os.path.isfile(args.probe) or not os.path.isdir(args.sd_dir) or not 1 <= args.timeout <= 86400:
            print("media_plan_cells: --probe must be a file, --sd-dir a folder, --timeout 1..86400", file=sys.stderr)
            return 2
        grid = GRIDS[args.grid][:MAX_GRID]
        if args.cell:
            try:
                grid = [parse_cell(text) for text in args.cell[:MAX_GRID]]
            except ValueError as exc:
                print(f"media_plan_cells: {exc}", file=sys.stderr)
                return 2
        hard_fail = 0
        with open(args.out, "a", encoding="utf-8") as out:
            for i, shape in enumerate(grid, 1):
                if not valid_shape(*shape[:4]):
                    return 2
                cell = run_probe(args.probe, args.sd_dir, shape, args.timeout)
                out.write(json.dumps(cell, sort_keys=True) + "\n")
                out.flush()
                state = f"FAILED ({cell['exit']})" if cell.get("failed") else f"{cell['total_s']:.1f} s"
                kernel = "" if attention_of(shape) == "whole" else " sliced"
                print(f"[{i}/{len(grid)}] {shape[0]}x{shape[1]} steps {shape[2]} {shape[3]}{kernel}: {state}",
                      flush=True)
                # Exit code 2 is the probe's own "bad arguments or bad model folder": not a measurement.
                if cell.get("failed") and cell.get("exit") == 2:
                    hard_fail += 1
        return 1 if hard_fail else 0

    try:
        report = fit_law(read_cells(args.cells))
    except (OSError, ValueError, KeyError) as exc:
        print(f"media_plan_cells: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    if args.rust:
        print(rust_constant(report["law"], args.source))
    return 0


if __name__ == "__main__":
    sys.exit(main())
