#!/usr/bin/env python3
"""Tests for `scripts/unused-modules.py` (PRC-78): what counts as use, and both ways the check fails.

Inputs: small made-up crates in a temporary folder. Standard library only; no network.
"""

import contextlib
import importlib.util
import io
import pathlib
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("unused_modules", REPO_ROOT / "scripts" / "unused-modules.py")
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)

LIB = """pub mod called;
pub(crate) mod after_tests;
pub mod only_comment;
pub mod only_test;
"""
MAIN = """// only_comment is described here
fn main() { demo::called::go(); }
#[cfg(test)]
mod tests {
    use demo::only_test;
}
fn later() { demo::after_tests::go(); }
"""


class TestUnusedModules(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = pathlib.Path(self.tmp.name)
        self.src = self.repo / "crates" / "demo" / "src"
        (self.repo / "crates" / "demo" / "tests").mkdir(parents=True)
        self.src.mkdir()
        (self.src / "lib.rs").write_text(LIB)
        (self.src / "main.rs").write_text(MAIN)
        (self.repo / "crates" / "demo" / "tests" / "t.rs").write_text("use demo::only_test;\n")
        for name in ("called", "after_tests", "only_comment", "only_test"):
            (self.src / f"{name}.rs").write_text(f"pub fn go() {{ {name}(); }}\n")
        # The script looks at its own repository; point it at the made-up one.
        old, tool.REPO = tool.REPO, self.repo
        self.addCleanup(setattr, tool, "REPO", old)

    def check(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = tool.main(["--check"])
        return code, out.getvalue()

    def test_comments_tests_and_the_module_itself_are_no_use(self):
        unused, _ = tool.unused_modules(self.repo)
        self.assertEqual([n for n, _ in unused], ["only_comment", "only_test"])

    def test_the_check_wants_a_line_and_wants_it_gone_after_connecting(self):
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn("only_test.rs: nothing uses this module", out)
        for name in ("only_comment", "only_test"):
            path = self.src / f"{name}.rs"
            path.write_text(f"{tool.MARKER} not yet.\n" + path.read_text())
        self.assertEqual(self.check()[0], 0)
        path = self.src / "called.rs"
        path.write_text(f"{tool.MARKER} not yet.\n" + path.read_text())
        code, out = self.check()
        self.assertEqual(code, 1)
        self.assertIn("called.rs: this module is used now", out)


if __name__ == "__main__":
    unittest.main()
