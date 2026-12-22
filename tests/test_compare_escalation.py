# =============================================================================
# File: tests/test_compare_escalation.py
# Purpose: unit tests of scripts/decision/compare_escalation.py: the counts and chances against values worked out by
#          trying every possibility, and inputs that must be refused.
# Security: covers escalated or mismatched files, bad ids (CWE-117, CWE-1236), unreadable confidences (CWE-636) and
#          an output file that exists (CWE-367).
# Dependencies: Python 3 standard library (unittest).
# =============================================================================
"""Tests for scripts/decision/compare_escalation.py."""

import contextlib
import importlib.util
import io
import itertools
import json
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "compare_escalation", Path(__file__).resolve().parents[1] / "scripts" / "decision" / "compare_escalation.py")
c = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(c)

# (first chosen, second chosen, confidence of the first); the right answer is always option 0.
ITEMS = {"q:1": (0, 0, 0.95), "q:2": (1, 0, 0.40), "q:3": (1, 0, 0.55), "q:4": (0, 1, 0.50), "q:5": (1, 1, 0.30),
         "q:6": (1, 0, 0.90), "q:7": (0, 0, 0.60)}


class CompareTests(unittest.TestCase):
    """Everything runs through files, as on the command line."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        for name, column in (("first", 0), ("second", 1)):
            self.write(name, [self.line(k, v[column]) for k, v in ITEMS.items()])
        self.decisions = [{"id": k, "chosen": v[0], "confidence": v[2]} for k, v in ITEMS.items()]
        self.confidences()

    def line(self, key, chosen, **more):
        """One plain decide answer."""
        return {"id": key, "answer": 0, "result": {"kind": "choice", "options": ["a", "b"], "chosen": chosen}, **more}

    def write(self, name, lines):
        """One JSON line per entry."""
        (self.dir / name).write_text("".join(json.dumps(x) + "\n" for x in lines), encoding="utf-8")

    def confidences(self):
        """The `nxdb escalate decide` output."""
        (self.dir / "dec").write_text(json.dumps({"decisions": self.decisions}), encoding="utf-8")

    def run_it(self, *more):
        """(exit code, standard output, standard error)"""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = c.main([str(self.dir / "first"), str(self.dir / "second"), "--decisions", str(self.dir / "dec"), *more])
        return code, out.getvalue(), err.getvalue()

    def rows(self):
        """The paired items."""
        d = self.dir
        return c.pair(c.read_answers(d / "first"), c.read_answers(d / "second"), c.read_confidences(d / "dec"))

    def test_counts(self):
        r = c.compare(self.rows(), 0.6)  # asks q:2 to q:5 again; q:7 with exactly 0.6 is sure
        self.assertEqual((r["twice"], r["fixed"], r["broken"], r["both"]), (4, 2, 1, 4))
        self.assertAlmostEqual(r["random"], 3 + 2 * 4 / 7)
        nobody, everybody = c.compare(self.rows(), 0), c.compare(self.rows(), 1)
        self.assertEqual((nobody["twice"], nobody["both"], nobody["p_first"]), (0, 3, 1.0))
        self.assertEqual((everybody["twice"], everybody["both"], everybody["p_second"]), (7, 5, 1.0))

    def test_chances_match_trying_everything(self):
        change = [1, 1, 1, -1, -1, 0, 0, 0]
        for picked in range(len(change) + 1):
            sums = [sum(x) for x in itertools.combinations(change, picked)]
            for gained in range(-3, 4):
                expect = sum(s >= gained for s in sums) / len(sums)
                self.assertAlmostEqual(c.random_at_least(3, 2, 3, picked, gained), expect)
        for better, worse in ((0, 0), (5, 0), (6, 2), (3, 3)):
            n = better + worse
            uneven = sum(abs(2 * sum(x) - n) >= abs(better - worse) for x in itertools.product((0, 1), repeat=n))
            self.assertAlmostEqual(c.sign_test(better, worse), uneven / 2**n)

    def test_tables_and_rows(self):
        code, out, err = self.run_it("--thresholds", "0.6", "--rows", str(self.dir / "rows.csv"))
        self.assertEqual((code, err), (0, ""))
        self.assertIn("All: 7 questions; first model alone 3 (42.9 %) right, second model alone 5 (71.4 %) right", out)
        self.assertIn("| 0.6 | 4 (57.1 %) | 4 (57.1 %) | 2 / 1 | 4.1 |", out)
        self.assertEqual(out.count("questions;"), 1)
        lines = (self.dir / "rows.csv").read_text(encoding="utf-8").split("\n")
        self.assertEqual(lines[:3], ["id,kind,first_right,second_right,first_confidence", "q:1,choice,1,1,0.950000",
                                     "q:2,choice,0,1,0.400000"])
        self.assertEqual(self.run_it("--rows", str(self.dir / "rows.csv"))[:2], (2, ""))

    def test_refusals(self):
        good = {n: (self.dir / n).read_bytes() for n in ("first", "second", "dec")}
        plain = [self.line(k, v[0]) for k, v in ITEMS.items()]
        other = [{**x, "result": {**x["result"], "options": ["a", "c"]}} for x in plain]
        bad = {
            "escalating run": ("first", [*plain[:-1], self.line("q:7", 0, escalation={"step": "accept"})]),
            "same items": ("second", plain[:-1]),
            "disagree about item q:1": ("second", other),
            "line 8 is not": ("first", [*plain, plain[0]]),
            "line 1 is not": ("first", [self.line("=1+1", 0)]),
            "line 2 is not": ("first", [plain[0], self.line("q:2", 2)]),
            "no answers": ("first", []),
        }
        for text, (name, lines) in bad.items():
            self.write(name, lines)
            code, out, err = self.run_it()
            self.assertEqual((code, out), (2, ""), text)
            self.assertIn(text, err)
            (self.dir / name).write_bytes(good[name])
        for value in (float("nan"), 1.5, -0.1, True, "0.9", None):
            self.decisions[0]["confidence"] = value
            self.confidences()
            self.assertEqual(self.run_it()[:2], (2, ""), value)
        self.decisions[0].update(confidence=0.9, chosen=1)
        self.confidences()
        self.assertIn("disagree about item q:1", self.run_it()[2])
        for text in ("1.1", "nan", "x", "", ",".join(["0.5"] * 21)):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                c.main(["a", "b", "--decisions", "d", "--thresholds", text])


if __name__ == "__main__":
    unittest.main()
