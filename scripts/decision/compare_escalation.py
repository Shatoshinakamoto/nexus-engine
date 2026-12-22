#!/usr/bin/env python3
# =============================================================================
# File: scripts/decision/compare_escalation.py
# Purpose: says what a second model gains on questions with known answers, before you use
#          `nexus-runtime decide --escalate-below` (NBS-48, NXDB-74). From the plain answers of two models it works
#          out, for each threshold: the right answers of the first model alone, of the second alone and of both
#          together, how many questions are asked twice, and what the same number of second questions gives when they
#          are picked at random instead of by the first model's confidence.
# Inputs:  two outputs of `nexus-runtime decide --items` (same items, each with its known answer) and the output of
#          `nxdb escalate decide` for the first model, which holds every confidence read through its temperature.
#          Local files named by the user; their content is UNTRUSTED.
# Outputs: Markdown tables on standard output; with --rows a CSV of ids and numbers (no question or option text).
# Security controls:
#   - JSON only, never pickle or eval (CWE-502, CWE-94); at most 64 MiB a file and 100,000 items (CWE-400).
#   - Types and ranges are checked, and ids must match an allow-list, so nothing in a file can start a terminal
#     escape or a spreadsheet formula (CWE-20, CWE-117, CWE-1236).
#   - Files that don't fit together stop the script with exit code 2 and no table (CWE-636). That includes the output
#     of an escalating run, which already mixes the answers of two models.
#   - The CSV is created new; nothing is overwritten (CWE-367).
# Dependencies: Python 3 standard library only.
# Usage: python3 -I scripts/decision/compare_escalation.py FIRST.jsonl SECOND.jsonl --decisions FIRST.json
#          [--thresholds 0.6,0.7,0.8,0.9] [--rows NEW.csv]
# =============================================================================
"""Compare one model alone, another alone, and the first asking the second when unsure."""

import argparse
import csv
import json
import math
import os
import re
import sys

MAX_BYTES = 64 * 1024 * 1024
MAX_ITEMS = 100_000
# SECURITY: the first character is a letter or a digit, so an id can't be read as a formula (CWE-1236).
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}\Z")
KINDS = ("choice", "score", "yes_no")


class Refused(Exception):
    """An input that can't be used; the text goes to the user and never holds file content."""


def read_text(path: str) -> str:
    """The text of `path`, refused above the size limit (CWE-400)."""
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise Refused(f"{path}: larger than {MAX_BYTES} bytes")
        return data.decode("utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise Refused(f"{path}: {type(e).__name__}") from None


def index(value: object, size: int) -> int:
    """`value` as an option number below `size` (true and false are not numbers here)."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < size:
        raise ValueError
    return value


def read_answers(path: str) -> dict:
    """{id: (kind, options, known answer, chosen answer)} of one plain `decide` output, in file order."""
    rows = {}
    for n, line in enumerate(read_text(path).splitlines(), 1):
        if not line.strip():
            continue
        try:
            d = json.loads(line)
            if "escalation" in d:
                raise Refused(f"{path}: line {n} comes from an escalating run; use each model's plain answers")
            r, key = d["result"], d["id"]
            options = tuple(r["options"])
            if r["kind"] not in KINDS or not ID_RE.match(key) or key in rows:
                raise ValueError
            rows[key] = (r["kind"], options, index(d["answer"], len(options)), index(r["chosen"], len(options)))
        except (ValueError, KeyError, TypeError, RecursionError):
            raise Refused(f"{path}: line {n} is not a plain decide answer with a known answer and its own id") from None
        if len(rows) > MAX_ITEMS:
            raise Refused(f"{path}: more than {MAX_ITEMS} items")
    if not rows:
        raise Refused(f"{path}: no answers")
    return rows


def read_confidences(path: str) -> dict:
    """{id: (chosen answer, confidence)} from the output of `nxdb escalate decide`."""
    try:
        rows = {}
        for d in json.loads(read_text(path))["decisions"]:
            c = d["confidence"]
            # SECURITY: NaN fails this test too, so no unreadable confidence counts as sure (CWE-636).
            if isinstance(c, bool) or not isinstance(c, (int, float)) or not 0 <= c <= 1:
                raise ValueError
            rows[d["id"]] = (d["chosen"], float(c))
        return rows
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Refused(f"{path}: not the output of `nxdb escalate decide`") from None


def pair(first: dict, second: dict, confidences: dict) -> list:
    """One (id, kind, first right?, second right?, confidence of the first) per item; the three files must agree."""
    if first.keys() != second.keys() or first.keys() != confidences.keys():
        raise Refused("the three files are not about the same items")
    out = []
    for key, (kind, options, answer, chosen) in first.items():
        if second[key][:3] != (kind, options, answer) or confidences[key][0] != chosen:
            raise Refused(f"the files disagree about item {key}")
        out.append((key, kind, chosen == answer, second[key][3] == answer, confidences[key][1]))
    return out


def sign_test(better: int, worse: int) -> float:
    """Exact two-sided sign test: how often chance alone gives a split at least this uneven."""
    n, low = better + worse, min(better, worse)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(low + 1)) / 2**n)


def random_at_least(gains: int, losses: int, same: int, picked: int, gained: int) -> float:
    """Chance that `picked` questions drawn at random change the right answers by `gained` or more.

    `gains` questions are right only with the second model, `losses` only with the first, `same` with both or neither.
    """
    ways = sum(
        math.comb(gains, g) * math.comb(losses, k) * math.comb(same, picked - g - k)
        for g in range(min(gains, picked) + 1)
        for k in range(min(losses, picked - g) + 1)
        if g - k >= gained
    )
    return ways / math.comb(gains + losses + same, picked)


def compare(rows: list, threshold: float) -> dict:
    """The counts for one threshold. As in the escalation rule, a confidence below the threshold is unsure."""
    n = len(rows)
    first, second = sum(r[2] for r in rows), sum(r[3] for r in rows)
    twice = [r for r in rows if r[4] < threshold]
    fixed = sum(r[3] and not r[2] for r in twice)
    broken = sum(r[2] and not r[3] for r in twice)
    gains, losses = sum(r[3] and not r[2] for r in rows), sum(r[2] and not r[3] for r in rows)
    return {
        "twice": len(twice), "both": first + fixed - broken, "fixed": fixed, "broken": broken,
        "random": first + (second - first) * len(twice) / n,
        "p_random": random_at_least(gains, losses, n - gains - losses, len(twice), fixed - broken),
        "p_first": sign_test(fixed, broken),
        # Where the second model was not asked, the first one's answer stands instead of the second one's.
        "p_second": sign_test(losses - broken, gains - fixed),
    }


def table(name: str, rows: list, thresholds: list) -> str:
    """One Markdown table for a group of items."""
    n = len(rows)
    share = lambda k: f"{k:g} ({100 * k / n:.1f} %)"  # noqa: E731
    p = lambda x: "< 0.001" if x < 0.001 else f"{x:.3f}"  # noqa: E731
    out = [
        f"{name}: {n} questions; first model alone {share(sum(r[2] for r in rows))} right, "
        f"second model alone {share(sum(r[3] for r in rows))} right", "",
        "| Threshold | Asked twice | Right with both | Fixed / broken | Same number picked at random "
        "| Chance of that at random | p against first alone | p against second alone |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for t in thresholds:
        c = compare(rows, t)
        out.append(
            f"| {t:g} | {share(c['twice'])} | {share(c['both'])} | {c['fixed']} / {c['broken']} "
            f"| {c['random']:.1f} | {p(c['p_random'])} | {p(c['p_first'])} | {p(c['p_second'])} |"
        )
    return "\n".join(out)


def thresholds(text: str) -> list:
    """Up to 20 numbers from 0 to 1, comma-separated."""
    values = [float(x) for x in text.split(",")]
    if len(values) > 20 or not all(0 <= v <= 1 for v in values):
        raise ValueError
    return values


def main(argv: list) -> int:
    """Command line; exit code 0 with tables, 2 when an input is refused."""
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("first", help="plain decide output of the first (small) model")
    a.add_argument("second", help="plain decide output of the second (larger) model")
    a.add_argument("--decisions", required=True, help="`nxdb escalate decide` output for the first model")
    a.add_argument("--thresholds", type=thresholds, default=[0.6, 0.7, 0.8, 0.9], help="0..1, comma-separated")
    a.add_argument("--rows", help="also write one line per item to this new CSV file")
    args = a.parse_args(argv)
    try:
        rows = pair(read_answers(args.first), read_answers(args.second), read_confidences(args.decisions))
        if args.rows:
            # SECURITY: mode "x" refuses an existing file or link (CWE-367, CWE-59).
            with open(args.rows, "x", encoding="utf-8", newline="") as f:
                w = csv.writer(f, lineterminator="\n")
                w.writerow(["id", "kind", "first_right", "second_right", "first_confidence"])
                w.writerows([k, kind, int(x), int(y), f"{c:.6f}"] for k, kind, x, y, c in rows)
    except (Refused, OSError) as e:
        text = str(e) if isinstance(e, Refused) else f"{os.path.basename(args.rows)}: {type(e).__name__}"
        print(f"error: {text}", file=sys.stderr)
        return 2
    groups = [("All", rows)] + [(k, [r for r in rows if r[1] == k]) for k in KINDS]
    shown = [g for g in groups if g[1]]
    if len(shown) == 2:  # one kind only: its table is the same as the first one
        shown.pop()
    print("\n\n".join(table(name, group, args.thresholds) for name, group in shown))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
