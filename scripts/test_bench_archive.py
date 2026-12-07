#!/usr/bin/env python3
"""Unit tests for scripts/bench_archive.py (TEST TOOLING, no network, no shell).

Covers the security rules of the benchmark archive and its metric extraction:
- ZIP member names are allow-listed (zip-slip, CWE-22) both when written and when verified;
- `verify` rejects symlink members (CWE-59), zip bombs over the inflate cap (CWE-409) and secrets in members
  (CWE-532), and finds changed, missing and extra files in an entry (NIST AU-9, AU-10);
- raw.zip bytes are deterministic (same input, same SHA-256);
- metric extraction keeps the false-positive fixes found during the 2026-12-02 backfill.

Real entries are copied to a temporary folder before any tampering; the committed archive is only read.
Run: python3 -I scripts/test_bench_archive.py
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import os
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).with_name("bench_archive.py")
SPEC = importlib.util.spec_from_file_location("bench_archive", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("cannot load bench_archive.py")
B = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(B)

# Fake secret, assembled at run time so secret scanners do not flag this file.
FAKE_GH = "ghp_" + "a1B2" * 8


def raw_zip(members, symlink=None, declared_size=None):
    """Hand-build a ZIP without bench_archive's name checks, to feed hostile archives to verify_zip."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members:
            info = zipfile.ZipInfo(name, date_time=B.FIXED_TIME)
            info.external_attr = ((0o120777 if name == symlink else 0o100644) << 16)
            z.writestr(info, data)
    return buf.getvalue()


class MemberNames(unittest.TestCase):
    def test_traversal_and_absolute_names_are_refused(self) -> None:
        for bad in ("../x", "a/../../x", "/etc/passwd", "C:/x", "a\\b", "a/..", ""):
            self.assertIsNone(B.MEMBER_RE.match(bad), bad)
        for good in ("run/RUN.md", "raw/report (1).json", "run/logs/a-b_c.log"):
            self.assertIsNotNone(B.MEMBER_RE.match(good), good)

    def test_build_zip_refuses_a_bad_name(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            B.build_zip([("../evil", b"x")])
        self.assertEqual(cm.exception.code, 2)

    def test_build_zip_is_deterministic(self) -> None:
        members = [("b.txt", b"two"), ("a.txt", b"one" * 1000)]
        one, two = B.build_zip(members), B.build_zip(list(reversed(members)))
        self.assertEqual(hashlib.sha256(one).hexdigest(), hashlib.sha256(two).hexdigest())
        with zipfile.ZipFile(io.BytesIO(one)) as z:
            self.assertEqual(z.namelist(), ["a.txt", "b.txt"])


class VerifyZip(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def check(self, data: bytes) -> list:
        p = os.path.join(self.tmp, "raw.zip")
        with open(p, "wb") as f:
            f.write(data)
        return B.verify_zip(p)

    def test_clean_zip_passes(self) -> None:
        self.assertEqual(self.check(B.build_zip([("run/RUN.md", b"10 tok/s")])), [])

    def test_zip_slip_member_is_reported(self) -> None:
        self.assertTrue(any("unsafe ZIP member" in p for p in self.check(raw_zip([("../../x", b"x")]))))

    def test_symlink_member_is_reported(self) -> None:
        probs = self.check(raw_zip([("link", b"/etc/passwd")], symlink="link"))
        self.assertTrue(any("symlink" in p for p in probs), probs)

    def test_secret_in_member_is_reported(self) -> None:
        probs = self.check(raw_zip([("run/log.txt", ("token " + FAKE_GH).encode())]))
        self.assertTrue(any("secret" in p for p in probs), probs)

    def test_zip_bomb_is_not_inflated(self) -> None:
        old = B.MAX_INFLATE
        B.MAX_INFLATE = 1024  # small cap so the test stays fast
        try:
            probs = self.check(raw_zip([("big.bin", b"\0" * 4096)]))
        finally:
            B.MAX_INFLATE = old
        self.assertTrue(any("inflate" in p for p in probs), probs)

    def test_garbage_is_not_a_zip(self) -> None:
        self.assertTrue(any("not a valid ZIP" in p for p in self.check(b"not a zip")))


class VerifyEntry(unittest.TestCase):
    """Copies one committed entry and its source run into a temporary archive, then tampers with the copy."""

    def setUp(self) -> None:
        ids = [e for e in sorted(os.listdir(B.BENCH)) if os.path.isfile(os.path.join(B.BENCH, e, "manifest.json"))]
        self.assertTrue(ids, "no committed benchmark entries")
        self.bid = ids[0]
        self.tmp = tempfile.mkdtemp()
        self.hist = os.path.join(self.tmp, "HistoryTest")
        shutil.copytree(os.path.join(B.BENCH, self.bid), os.path.join(self.hist, "benchmarks", self.bid))
        shutil.copytree(os.path.join(B.HIST, "runs", self.bid), os.path.join(self.hist, "runs", self.bid))
        self.saved = (B.HIST, B.BENCH)
        B.HIST, B.BENCH = self.hist, os.path.join(self.hist, "benchmarks")
        self.folder = os.path.join(B.BENCH, self.bid)

    def tearDown(self) -> None:
        B.HIST, B.BENCH = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_untouched_copy_is_clean(self) -> None:
        self.assertEqual(B.verify_entry(self.bid), [])

    def test_changed_report_is_found(self) -> None:
        with open(os.path.join(self.folder, "REPORT.md"), "a", encoding="utf-8") as f:
            f.write("\nedited later\n")
        self.assertIn("changed: REPORT.md", B.verify_entry(self.bid))

    def test_extra_and_missing_files_are_found(self) -> None:
        Path(self.folder, "extra.txt").write_text("x", encoding="utf-8")
        os.remove(os.path.join(self.folder, "metrics.json"))
        probs = B.verify_entry(self.bid)
        self.assertIn("not in the manifest: extra.txt", probs)
        self.assertIn("missing: metrics.json", probs)

    def test_changed_source_run_is_found(self) -> None:
        with open(os.path.join(self.hist, "runs", self.bid, "manifest.json"), "a", encoding="utf-8") as f:
            f.write("\n")
        self.assertTrue(any("source run" in p for p in B.verify_entry(self.bid)))


class Metrics(unittest.TestCase):
    def names(self, text: str) -> dict:
        return {(r["name"], r["value"]) for r in B.text_metrics(text, "t")}

    def test_prose_tokens_per_second(self) -> None:
        self.assertIn(("tokens_per_s", 10.2), self.names("decode reached 10.2 tok/s after the change"))

    def test_rate_per_gb_is_not_tokens_per_second(self) -> None:
        self.assertNotIn(("tokens_per_s", 28.1), self.names("28.1 tok/s per GB of RAM"))

    def test_key_value_is_taken_once(self) -> None:
        rows = B.text_metrics("ttft_ms=210413 tok/s=0.02", "t")
        self.assertFalse(any(r["value"] == 210413 and r["name"] == "tokens_per_s" for r in rows), rows)
        self.assertTrue(any(r["name"] == "ttft_ms" and r["value"] == 210413 for r in rows), rows)

    def test_log_timestamp_is_not_power(self) -> None:
        self.assertFalse(any("power" in n or "watt" in n for n, _ in self.names("0.00.382.846 W llama_model_load")))

    def test_json_tokens_per_second_key(self) -> None:
        rows = B.json_metrics({"result": {"tokens_per_second": 7.5}}, "r.json")
        self.assertTrue(any(r["value"] == 7.5 for r in rows), rows)

    def test_energy_measure_report_keys_and_units(self) -> None:
        # DIAG-3: the `nexus-ollama energy-measure` JSON is picked up with units; a missing reading adds no row.
        rows = B.json_metrics({"energy_j": 120.5, "avg_power_w": 40.2, "joules_per_token": 0.6, "wall_s": 3.0,
                               "tokens": 200, "zones": ["package-0"]}, "results/energy.json")
        got = {r["name"]: (r["value"], r["unit"]) for r in rows}
        self.assertEqual(got["energy_j"], (120.5, "J"))
        self.assertEqual(got["avg_power_w"], (40.2, "W"))
        self.assertEqual(got["joules_per_token"], (0.6, "J/token"))
        self.assertNotIn("tokens", got)
        missing = B.json_metrics({"energy_j": {"status": "not_permitted", "detail": "root only"}}, "e.json")
        self.assertEqual(missing, [])


class StandardMetrics(unittest.TestCase):
    """BENCH-4: the standard metrics file (scripts/bench_metrics.py) and its use by the archive."""

    def test_rows_checked_and_file_never_overwritten(self) -> None:
        m = B.bm.BenchMetrics("benchmark-native")
        self.assertTrue(m.push("total_tokens_per_s", 12.5, "tok/s", "model.nexus\nFAKE"))
        self.assertEqual(m.metrics[0]["context"], "model.nexusFAKE")
        self.assertFalse(m.push("bad name", 1.0))
        self.assertFalse(m.push("x", float("nan")))
        self.assertFalse(m.push("x", True))
        self.assertFalse(m.push("x", 1.0, "<b>"))
        self.assertEqual(B.bm.BenchMetrics("../x").harness, "harness")
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "metrics.json")
            m.write_new(p)
            with self.assertRaises(FileExistsError):
                m.write_new(p)
            rows = B.file_metrics(p, "results/metrics.json")
        self.assertEqual(rows, [{"name": "total_tokens_per_s", "value": 12.5, "unit": "tok/s",
                                 "context": "model.nexusFAKE", "source": "results/metrics.json"}])

    def test_hostile_standard_rows_are_dropped(self) -> None:
        obj = {"schema": B.bm.SCHEMA, "harness": "x", "metrics": [
            {"name": "ok_row", "value": 1, "unit": "s"}, {"name": "<script>", "value": 1},
            {"name": "inf", "value": float("inf")}, "junk", {"name": "s", "value": "7"}]}
        self.assertEqual([r["name"] for r in B.bm.read_rows(obj)], ["ok_row"])
        self.assertIsNone(B.bm.read_rows({"schema": "other", "metrics": []}))


if __name__ == "__main__":
    unittest.main(verbosity=2)
