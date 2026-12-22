#!/usr/bin/env python3
"""scripts/bench/test_nbs_adapters.py -- unit tests for the NBS-4 benchmark adapters (no network, no model).

Covers answer extraction and normalisation on hostile and typical model output (CWE-1333: long inputs finish fast),
pinned-source bookkeeping, seeded item selection, and item building from small synthetic source files.
Run: python3 -I -m unittest discover -s scripts/bench
"""

import json
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import nbs_adapters as A  # noqa: E402


class Extraction(unittest.TestCase):
    def test_gsm8k(self):
        self.assertEqual(A.extract_gsm8k("so 3+4\n#### 1,234"), "1234")
        self.assertEqual(A.extract_gsm8k("The answer is 18 dollars."), "18")
        self.assertIsNone(A.extract_gsm8k("no digits here"))
        it = {"answer": "18"}
        self.assertEqual(A.score_item("gsm8k", it, "#### 18.0")[0], 1)
        self.assertEqual(A.score_item("gsm8k", it, "#### 19")[0], 0)

    def test_boxed(self):
        self.assertEqual(A.last_boxed("x \\boxed{1} then \\boxed{\\frac{1}{2}}"), "\\frac{1}{2}")
        self.assertIsNone(A.last_boxed("\\boxed{unclosed"))
        self.assertIsNone(A.last_boxed("nothing"))

    def test_math_normalise(self):
        self.assertTrue(A.math_equal("\\dfrac{1}{2}", "\\frac12"))
        self.assertTrue(A.math_equal("x = 5", "5"))
        self.assertTrue(A.math_equal("10.00", "10"))
        self.assertTrue(A.math_equal("\\text{(C)}", "(C)"))
        self.assertTrue(A.math_equal("90^\\circ", "90"))
        self.assertTrue(A.math_equal("\\left( 3, \\frac{\\pi}{2} \\right)", "\\left( 3, \\frac{\\pi}{2} \\right)"))
        self.assertFalse(A.math_equal("\\frac{1}{3}", "\\frac{1}{2}"))
        self.assertFalse(A.math_equal(None, "1"))

    def test_bbh(self):
        it = {"target": "(B)"}
        self.assertEqual(A.score_item("bbh", it, "...\nSo the answer is (B).")[0], 1)
        self.assertEqual(A.score_item("bbh", it, "So the answer is (B) Yes.")[0], 1)
        self.assertEqual(A.score_item("bbh", it, "So the answer is (C).")[0], 0)
        self.assertEqual(A.score_item("bbh", {"target": "False"}, "So the answer is **False**.")[0], 1)
        self.assertEqual(A.score_item("bbh", {"target": "4"}, "So the answer is 45.")[0], 0)
        self.assertEqual(A.score_item("bbh", it, "I refuse")[0], 0)
        self.assertEqual(A.score_item("bbh", it, "So, the correct answer is (B) The plums.")[0], 1)
        self.assertEqual(A.score_item("bbh", it, "Final answer: (B)")[0], 1)
        self.assertEqual(A.score_item("bbh", it, "The answer is:\n\n(B)")[0], 1)
        self.assertEqual(A.score_item("bbh", {"target": "01/12/2011"}, "the answer is \\(\\boxed{01/12/2011}\\).")[0], 1)

    def test_mmlu_pro(self):
        self.assertEqual(A.extract_choice("...so the answer is (C)."), "C")
        self.assertEqual(A.extract_choice("Answer: B"), "B")
        self.assertIsNone(A.extract_choice("I think it is K"))
        it = {"answer": "J", "options": list("abcdefghij"), "question": "q", "category": "law"}
        self.assertIn("J. j", A.prompt("mmlu-pro", it))
        self.assertEqual(A.score_item("mmlu-pro", it, "the answer is (J)")[0], 1)

    def test_jsonl_keeps_unicode_separators(self):
        rows = A.jsonl('{"q": "a\u2028b"}\n'.encode().decode("unicode_escape").encode("utf-8"))
        self.assertEqual(len(rows), 1)

    def test_hostile_output_is_fast(self):
        nasty = "\\boxed{" * 50_000 + "#### " + "1," * 100_000 + " the answer is " + "(" * 100_000
        t0 = time.time()
        A.last_boxed(nasty)
        A.extract_gsm8k(nasty)
        A.extract_bbh(nasty)
        A.norm_math("\\text{" * 2000)
        self.assertLess(time.time() - t0, 5.0)


class Bookkeeping(unittest.TestCase):
    def test_pins_are_hex(self):
        for name, src in A.SOURCES.items():
            for fname, (url, h) in src["files"].items():
                self.assertTrue(url.startswith("https://"), url)
                self.assertRegex(h, r"^[0-9a-f]{64}$", fname)
            self.assertRegex(A.dataset_digest(src["files"]), r"^[0-9a-f]{64}$", name)
        self.assertEqual(len(A.SOURCES["bbh"]["files"]), 27)

    def test_selection_is_seeded_and_stable(self):
        items = [{"id": f"i{n}"} for n in range(100)]
        a = A.select(items, 10, 1)
        self.assertEqual(a, A.select(items, 10, 1))
        self.assertNotEqual(a, A.select(items, 10, 2))
        self.assertEqual(len(a), 10)
        self.assertEqual(A.select(items, 0, 1), items)

    def test_shards_cover_every_item_once(self):
        items = [{"id": f"i{n:03d}"} for n in range(23)]
        for shards in (1, 4, 23):
            parts = [A.shard_items(items, s, shards) for s in range(shards)]
            self.assertEqual(sorted(i["id"] for p in parts for i in p), [i["id"] for i in items])
            self.assertLessEqual(max(map(len, parts)) - min(map(len, parts)), 1)
        # The last part of 24 would be empty; the others are out of range.
        for shard, shards in ((23, 24), (4, 4), (-1, 4), (0, 0), (0, 257)):
            with self.assertRaises(SystemExit):
                A.shard_items(items, shard, shards)

    def test_build_items(self):
        gsm = b'{"question": "q1", "answer": "work\\n#### 1,000"}\n{"question": "q2", "answer": "#### 7"}\n'
        items = A.build_items("gsm8k", {"test.jsonl": gsm})
        self.assertEqual([i["answer"] for i in items], ["1000", "7"])
        bbh = {"navigate.json": json.dumps({"examples": [{"input": "x", "target": "No"}]}).encode()}
        self.assertEqual(A.build_items("bbh", bbh)[0]["id"], "navigate-000")

    def test_quick_selection_picks_positions_of_the_base_set(self):
        import tempfile
        import types
        items = [{"id": f"i{n:03d}"} for n in range(50)]
        src, pack = {"benchmark": "gsm8k"}, {"items": {"sha256": "ab" * 32}}
        with tempfile.TemporaryDirectory() as d:
            def run(sel, **kw):
                f = Path(d) / "sel.json"
                f.write_text(json.dumps(sel))
                a = types.SimpleNamespace(selection=str(f), limit=kw.get("limit", 0), seed=kw.get("seed", 0))
                return A.quick_items(a, items, src, pack)
            base = {"benchmark": "gsm8k", "data_sha256": "ab" * 32, "n_items": 20, "seed": 3}
            sel = {"format": "nexus-bench-irt-selection-v1", "base": base, "indices": [0, 5, 19], "seed": 77,
                   "irt_sha256": "cd" * 32}
            chosen, seed = run(sel)
            pool = A.select(items, 20, 3)
            self.assertEqual(chosen, [pool[0], pool[5], pool[19]])
            self.assertEqual(seed, 77)
            # The whole pack as base keeps pack order (as a full run does).
            whole = dict(sel, base=dict(base, n_items=50), indices=[1, 2])
            self.assertEqual(run(whole)[0], items[1:3])
            for bad in (dict(sel, indices=[5, 0]), dict(sel, indices=[20]), dict(sel, format="x"),
                        dict(sel, base=dict(base, data_sha256="ef" * 32)), dict(sel, seed=True),
                        dict(sel, indices=[1.5])):
                with self.assertRaises(SystemExit):
                    run(bad)
            with self.assertRaises(SystemExit):
                run(sel, limit=5)

    def test_fixed_child_refuses_traversal(self):
        with self.assertRaises(SystemExit):
            A.fixed_child(Path("/tmp"), "../etc/passwd")
        with self.assertRaises(SystemExit):
            A.fixed_child(Path("/tmp"), ".hidden")


if __name__ == "__main__":
    unittest.main()
