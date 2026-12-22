"""Tests for scripts/real/media_plan_cells.py (plan rows LTX-E1..E5).

Purpose: check the law fit on made-up cells with a known answer (no model and no probe are needed), the strict
validation of a cells file, and that a failed probe run is recorded as a failed cell instead of being hidden.
Security controls checked here: cells from a file are type- and range-checked before use (CWE-20), an oversized
file is refused (CWE-400), and the probe is started without a shell with allow-listed values only (CWE-78).
Dependencies: Python standard library only.
"""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("media_plan_cells", ROOT / "scripts/real/media_plan_cells.py")
cells_mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = cells_mod
spec.loader.exec_module(cells_mod)

RESIDENT = 5_000_000_000
# Each decoder keeps a different amount loaded on top (the real engine does the same).
KEPT = {"full": 130_000_000, "banded": 0, "tiny": -190_000_000}


def quiet_main(*args):
    """Run the tool's main() with its report kept off the test output; returns the exit code."""
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        return cells_mod.main(list(args))


def made_up(width, height, steps, decode, role="fit"):
    """A cell from a known law: denoise 100 kB per latent cell, decode by pixels, 2 ms per cell and step."""
    lat, pix = (width // 8) * (height // 8), width * height
    per_pixel = {"full": 9000, "banded": 4000, "tiny": 300}[decode]
    step = 0.5 + 0.002 * lat + 1e-7 * lat * lat
    return {"engine": "sd-turbo", "width": width, "height": height, "steps": steps, "decode": decode, "role": role,
            "load_s": 12.0, "first_s": 3.0 + step, "step_s": step if steps > 1 else None,
            "decode_s": {"full": 4e-5, "banded": 6e-5, "tiny": 4e-6}[decode] * pix,
            "total_s": 0.0, "avail_before": 14_000_000_000, "resident": RESIDENT + KEPT[decode],
            "peak_load": RESIDENT + 900_000_000,
            "peak_denoise": RESIDENT + KEPT[decode] + 100_000 * lat,
            "peak_decode": RESIDENT + KEPT[decode] + per_pixel * pix}


def grid():
    out = [made_up(s, s, 2, "banded") for s in (128, 256, 384, 512, 640, 768)]
    out += [made_up(s, s, 1, d) for d in ("full", "tiny") for s in (256, 512, 768)]
    out += [made_up(512, 768, 2, "banded", "check"), made_up(384, 384, 4, "banded", "check"),
            made_up(640, 384, 1, "full", "check")]
    return out


class FitTests(unittest.TestCase):
    def test_least_squares_finds_a_known_curve(self):
        xs = [1024.0, 2304.0, 4096.0, 6400.0, 9216.0]
        c = cells_mod.lstsq(xs, [3.0 + 0.5 * x + 2e-4 * x * x for x in xs], (0, 1, 2))
        for got, want in zip(c, (3.0, 0.5, 2e-4)):
            self.assertAlmostEqual(got, want, delta=abs(want) * 1e-6)
        self.assertEqual(cells_mod.lstsq([1.0, 2.0, 3.0], [5.0, 5.0, 5.0], (0,)), [5.0, 0.0, 0.0])
        through_origin = cells_mod.lstsq([1.0, 2.0, 4.0], [2.0, 4.0, 8.0], (1,))
        self.assertEqual(through_origin[0], 0.0)
        self.assertAlmostEqual(through_origin[1], 2.0)
        with self.assertRaises(ValueError):
            cells_mod.lstsq([4.0, 4.0, 4.0], [1.0, 2.0, 3.0], (0, 1))

    def test_a_fitted_curve_never_falls_with_size(self):
        # Data that bend downward would give a negative curvature: the line is used instead.
        c = cells_mod.fit_curve([(1.0, 1.0), (2.0, 1.9), (3.0, 2.6), (4.0, 3.1)])
        self.assertEqual(c[2], 0.0)
        self.assertGreater(c[1], 0.0)
        # Data that fall with size: a constant at the largest value (safe side).
        self.assertEqual(cells_mod.fit_curve([(1.0, 9.0), (2.0, 5.0), (3.0, 1.0)]), [9.0, 0.0, 0.0])
        self.assertEqual(cells_mod.at([-5.0, 1.0, 0.0], 2.0), 0.0)
        # A line that would start below zero is refitted through the origin: no size gets a negative or zero cost.
        c = cells_mod.fit_curve([(1.0, 0.5), (2.0, 2.1), (3.0, 3.4), (4.0, 5.2)])
        self.assertTrue(all(v >= 0 for v in c), c)
        self.assertGreater(cells_mod.at(c, 0.5), 0.0)

    def test_the_law_is_recovered_and_checked_on_held_out_cells(self):
        report = cells_mod.fit_law(grid())
        law = report["law"]
        self.assertEqual(law["resident_bytes"], {d: RESIDENT + KEPT[d] for d in KEPT})
        self.assertEqual(law["load_peak_bytes"], RESIDENT + 900_000_000)
        self.assertAlmostEqual(cells_mod.at(law["denoise_extra"], 4096), 100_000 * 4096, delta=4096)
        self.assertAlmostEqual(cells_mod.at(law["decode_extra"]["full"], 512 * 512), 9000 * 512 * 512, delta=512 * 512)
        self.assertAlmostEqual(law["encode_s"], 3.0, places=6)
        self.assertEqual((report["fit_cells"], report["check_cells"]), (12, 3))
        # A perfect law: the held-out cells are predicted exactly and the margin sits at its floor.
        self.assertLess(report["mem_mean_abs_err_pct"]["check"], 0.11)
        self.assertLess(report["time_mean_abs_err_pct"]["check"], 0.11)
        self.assertEqual(law["margin"], 0.05)
        rust = cells_mod.rust_constant(law, "unit test")
        self.assertIn("pub const SD_TURBO_LAW: Law = Law {", rust)
        self.assertIn(f"resident_bytes: [{RESIDENT + KEPT['full']}, {RESIDENT}, {RESIDENT + KEPT['tiny']}],", rust)
        self.assertEqual(rust.count("Poly2 {"), 8)  # denoise, step, 3 decode memory, 3 decode time

    def test_the_margin_covers_the_worst_under_prediction(self):
        cells = grid()
        # One held-out cell really needed 20 % more than the law says.
        worst = next(c for c in cells if c["role"] == "check" and c["decode"] == "banded")
        worst["peak_denoise"] = int(worst["peak_denoise"] * 1.2)
        worst["peak_decode"] = int(worst["peak_decode"] * 1.2)
        report = cells_mod.fit_law(cells)
        self.assertGreater(report["worst_under_prediction_pct"], 10.0)
        self.assertGreaterEqual(report["law"]["margin"], report["worst_under_prediction_pct"] / 100 + 0.03 - 1e-9)

    def test_failed_cells_are_reported_not_fitted(self):
        cells = grid() + [{"engine": "sd-turbo", "width": 768, "height": 768, "steps": 1, "decode": "full",
                           "role": "fit", "failed": True, "exit": -9}]
        report = cells_mod.fit_law(cells)
        self.assertEqual(len(report["failed_cells"]), 1)
        self.assertEqual(report["fit_cells"], 12)
        with self.assertRaises(ValueError):
            cells_mod.fit_law([c for c in cells if c.get("failed")])


class ValidationTests(unittest.TestCase):
    def test_bad_cells_are_refused(self):
        good = made_up(512, 512, 2, "banded")
        self.assertIs(cells_mod.check_cell(good), good)
        for change in ({"width": 513}, {"width": 4096}, {"height": "512"}, {"steps": 0}, {"steps": 9},
                       {"decode": "weird"}, {"role": "other"}, {"load_s": -1}, {"load_s": float("nan")},
                       {"first_s": "3"}, {"peak_decode": True}, {"total_s": float("inf")}):
            self.assertIsNone(cells_mod.check_cell(dict(good, **change)), change)
        self.assertIsNone(cells_mod.check_cell([1, 2, 3]))
        self.assertFalse(cells_mod.valid_shape(512, 512, 1, "banded; rm -rf /"))

    def test_cells_file_is_validated_and_size_capped(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "cells.jsonl")
            with open(path, "w", encoding="utf-8") as handle:
                for cell in grid():
                    handle.write(json.dumps(cell) + "\n")
            self.assertEqual(len(cells_mod.read_cells(path)), len(grid()))
            self.assertEqual(quiet_main("fit", "--cells", path), 0)
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps({"width": 1}) + "\n")
            with self.assertRaises(ValueError):
                cells_mod.read_cells(path)
            self.assertEqual(quiet_main("fit", "--cells", path), 2)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(" " * (cells_mod.MAX_CELLS_FILE_BYTES + 1))
            with self.assertRaises(ValueError):
                cells_mod.read_cells(path)

    def test_a_custom_cell_is_parsed_strictly(self):
        self.assertEqual(cells_mod.parse_cell("512,768,2,banded,check"), (512, 768, 2, "banded", "check"))
        for bad in ("512,512,2,banded", "512,512,2,banded,fit,x", "513,512,2,banded,fit", "512,512,9,banded,fit",
                    "512,512,2,weird,fit", "512,512,2,banded,other", "-512,512,2,banded,fit", "5e2,512,2,banded,fit",
                    "512,512,2,banded;id,fit", "99999,512,2,banded,fit", ""):
            with self.assertRaises(ValueError, msg=bad):
                cells_mod.parse_cell(bad)

    def test_every_grid_cell_is_inside_the_engine_limits(self):
        for name, cells in cells_mod.GRIDS.items():
            self.assertLessEqual(len(cells), cells_mod.MAX_GRID, name)
            for width, height, steps, decode, role in cells:
                self.assertTrue(cells_mod.valid_shape(width, height, steps, decode), (name, width, height))
                self.assertIn(role, ("fit", "check"))


@unittest.skipIf(os.name == "nt", "the stand-in probe is a POSIX shell script")
class ProbeRunTests(unittest.TestCase):
    """`run` with a stand-in probe: a small script that prints a cell line or dies."""

    def fake_probe(self, folder, body):
        path = os.path.join(folder, "probe.sh")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("#!/bin/sh\n" + body)
        os.chmod(path, stat.S_IRWXU)
        return path

    def test_cells_are_written_and_a_killed_probe_becomes_a_failed_cell(self):
        with tempfile.TemporaryDirectory() as folder:
            line = json.dumps(dict(made_up(128, 128, 2, "banded"), role=None))
            # The stand-in answers only the 128 px cell and is "killed" (exit 137) for every other one.
            probe = self.fake_probe(folder, f"if [ \"$2\" = 128 ]; then echo '{line}'; else exit 137; fi\n")
            out = os.path.join(folder, "cells.jsonl")
            code = quiet_main("run", "--probe", probe, "--sd-dir", folder, "--out", out, "--grid", "quick")
            self.assertEqual(code, 0)
            with open(out, encoding="utf-8") as handle:
                cells = [json.loads(ln) for ln in handle]
            self.assertEqual(len(cells), len(cells_mod.GRID_QUICK))
            self.assertFalse(cells[0].get("failed"))
            self.assertEqual(cells[0]["role"], "fit")
            self.assertTrue(all(c.get("failed") and c["exit"] == 137 for c in cells[1:]))
            self.assertEqual(len(cells_mod.read_cells(out)), len(cells))

    def test_decoder_reaches_the_probe_only_as_a_fixed_environment_value(self):
        with tempfile.TemporaryDirectory() as folder:
            seen = os.path.join(folder, "seen.txt")
            probe = self.fake_probe(folder, f"echo \"$# ${{NEXUS_SD_DECODE:-unset}}\" >> '{seen}'; exit 3\n")
            os.environ["NEXUS_SD_DECODE"] = "tiny"  # an inherited value must not leak into a banded cell
            try:
                cell = cells_mod.run_probe(probe, folder, (256, 256, 1, "banded", "fit"), 30)
                cells_mod.run_probe(probe, folder, (256, 256, 1, "full", "fit"), 30)
            finally:
                del os.environ["NEXUS_SD_DECODE"]
            self.assertEqual((cell["failed"], cell["exit"]), (True, 3))
            with open(seen, encoding="utf-8") as handle:
                self.assertEqual(handle.read().split("\n")[:2], ["4 unset", "4 full"])

    def test_a_wrong_decoder_or_broken_output_is_not_taken_as_a_measurement(self):
        with tempfile.TemporaryDirectory() as folder:
            wrong = json.dumps(dict(made_up(256, 256, 1, "banded"), role=None))
            probe = self.fake_probe(folder, f"echo '{wrong}'\n")
            self.assertEqual(cells_mod.run_probe(probe, folder, (256, 256, 1, "tiny", "fit"), 30)["exit"],
                             "decoder-mismatch")
            probe = self.fake_probe(folder, "echo '{not json'\n")
            self.assertEqual(cells_mod.run_probe(probe, folder, (256, 256, 1, "banded", "fit"), 30)["exit"],
                             "no-output")
            bad = json.dumps(dict(made_up(256, 256, 1, "banded"), load_s=-5, role=None))
            probe = self.fake_probe(folder, f"echo '{bad}'\n")
            self.assertEqual(cells_mod.run_probe(probe, folder, (256, 256, 1, "banded", "fit"), 30)["exit"],
                             "bad-output")

    def test_bad_arguments_are_exit_2(self):
        with tempfile.TemporaryDirectory() as folder:
            out = os.path.join(folder, "o.jsonl")
            self.assertEqual(quiet_main("run", "--probe", folder, "--sd-dir", folder, "--out", out), 2)
            self.assertEqual(quiet_main("fit", "--cells", os.path.join(folder, "missing.jsonl")), 2)
            probe = self.fake_probe(folder, "exit 0\n")
            self.assertEqual(quiet_main("run", "--probe", probe, "--sd-dir", folder, "--out", out,
                                        "--cell", "512,512,2,banded;id,fit"), 2)
            self.assertFalse(os.path.exists(out))


if __name__ == "__main__":
    unittest.main()
