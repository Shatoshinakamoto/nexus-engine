"""Tests for scripts/mend_conflicts.py (plan row LTX-X1).

Purpose: prove on real Git merges in throw-away repositories that the mender keeps every entry both sides added to
an append-only log, never interleaves two entries, and leaves every case it is not sure about untouched.
Inputs: none from outside; each test builds its own repository under a temporary folder.
Security controls checked here: the path allow-list and unsafe-name refusal (CWE-22), link refusal (CWE-59),
fail-closed refusals when both sides changed one entry (NIST SI-10), and the marker check used before commits.
Dependencies: Python standard library and the `git` command, as the script itself.

The conflict markers in this file are built at run time (`"<" * 7`), so the file itself never looks conflicted.
"""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("mend_conflicts", ROOT / "scripts/mend_conflicts.py")
mend = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mend
spec.loader.exec_module(mend)

OPEN, MID, CLOSE = "<" * 7, "=" * 7, ">" * 7
LOG = "docs/CHANGELOG.md"


def entry(title, *lines):
    """One log entry in the project's shape: heading, a section, bullet lines, a blank line."""
    return f"## 2026-12-22 - {title}\n\n### Fixed\n" + "".join(f"- {line}\n" for line in lines) + "\n"


BASE = "# Changelog\n\n" + entry("old two", "b one", "b two") + entry("old one", "a one")


class Repo:
    """A throw-away Git repository with helpers to build a two-sided conflict."""

    def __init__(self, folder):
        self.dir = folder
        self.git("init", "-q", "-b", "main")

    def git(self, *args, check=True):
        # SECURITY: fixed argument lists, no shell; the identity and signing settings are forced so the tests do
        # not read or need the developer's own Git configuration.
        cmd = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
               "-c", "core.autocrlf=false", "-c", "merge.conflictstyle=merge", *args]
        return subprocess.run(cmd, cwd=self.dir, check=check, capture_output=True)

    def write(self, path, text, newline=""):
        full = Path(self.dir, path)
        full.parent.mkdir(parents=True, exist_ok=True)
        with open(full, "w", encoding="utf-8", newline=newline) as handle:
            handle.write(text)

    def read(self, path):
        with open(Path(self.dir, path), encoding="utf-8", newline="") as handle:
            return handle.read()

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def conflict(self, base, ours, theirs):
        """Commit `base` files, then `ours` on main and `theirs` on a branch, and merge; returns Git's exit code."""
        for path, text in base.items():
            self.write(path, text)
        self.commit("base")
        self.git("checkout", "-q", "-b", "theirs")
        for path, text in theirs.items():
            self.write(path, text)
        self.commit("theirs")
        self.git("checkout", "-q", "main")
        for path, text in ours.items():
            self.write(path, text)
        self.commit("ours")
        return self.git("merge", "--no-edit", "theirs", check=False).returncode

    def unmerged(self):
        out = self.git("diff", "--name-only", "--diff-filter=U").stdout.decode()
        return sorted(line for line in out.splitlines() if line)


def run_main(*args):
    """Run the tool's main() and return (exit code, printed text)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        code = mend.main(list(args))
    return code, out.getvalue()


class MendLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Repo(self.tmp.name)

    def add_top(self, new_entry):
        return BASE.replace("# Changelog\n\n", "# Changelog\n\n" + new_entry, 1)

    def test_both_sides_add_entries_at_the_top(self):
        ours, theirs = entry("ours", "o one"), entry("theirs", "t one")
        self.assertNotEqual(self.repo.conflict({LOG: BASE}, {LOG: self.add_top(ours)}, {LOG: self.add_top(theirs)}), 0)
        self.assertIn(OPEN, self.repo.read(LOG))
        code, text = run_main("--repo", self.repo.dir)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.repo.read(LOG), "# Changelog\n\n" + ours + theirs + BASE.split("\n\n", 1)[1])
        self.assertEqual(self.repo.unmerged(), [])  # staged, so the merge can be committed

    def test_entries_with_shared_lines_are_never_interleaved(self):
        # Both entries share "### Fixed", blank lines and a bullet. A line-wise "keep both sides" merge can weave
        # them together; whole entries must come out intact and next to each other.
        ours = entry("ours", "same bullet", "o two", "o three")
        theirs = entry("theirs", "t one", "same bullet", "t three")
        self.repo.conflict({LOG: BASE}, {LOG: self.add_top(ours)}, {LOG: self.add_top(theirs)})
        code, text = run_main("--repo", self.repo.dir)
        self.assertEqual(code, 0, text)
        merged = self.repo.read(LOG)
        self.assertIn(ours + theirs, merged)
        self.assertEqual(merged.count("same bullet"), 2)

    def test_identical_entry_on_both_sides_is_kept_once(self):
        same, extra = entry("same", "s one"), entry("extra", "x one")
        self.repo.conflict({LOG: BASE}, {LOG: self.add_top(same)}, {LOG: self.add_top(extra + same)})
        code, text = run_main("--repo", self.repo.dir)
        self.assertEqual(code, 0, text)
        merged = self.repo.read(LOG)
        self.assertEqual(merged.count("## 2026-12-22 - same"), 1)
        self.assertEqual(merged.count("## 2026-12-22 - extra"), 1)

    def test_one_side_edits_an_old_entry_while_the_other_adds(self):
        ours = self.add_top(entry("ours", "o one")).replace("- a one", "- a one (corrected)")
        theirs = self.add_top(entry("theirs", "t one"))
        self.repo.conflict({LOG: BASE}, {LOG: ours}, {LOG: theirs})
        code, text = run_main("--repo", self.repo.dir)
        self.assertEqual(code, 0, text)
        merged = self.repo.read(LOG)
        for wanted in ("- a one (corrected)", "## 2026-12-22 - ours", "## 2026-12-22 - theirs", "- b two"):
            self.assertIn(wanted, merged)

    def test_both_sides_edit_the_same_entry_is_refused_and_untouched(self):
        ours, theirs = BASE.replace("- a one", "- a one OURS"), BASE.replace("- a one", "- a one THEIRS")
        self.repo.conflict({LOG: BASE}, {LOG: ours}, {LOG: theirs})
        before = self.repo.read(LOG)
        code, text = run_main("--repo", self.repo.dir)
        self.assertEqual(code, 2, text)
        self.assertIn("REFUSED", text)
        self.assertEqual(self.repo.read(LOG), before)  # exactly as Git left it, markers and all
        self.assertEqual(self.repo.unmerged(), [LOG])

    def test_removed_on_one_side_and_edited_on_the_other_is_refused(self):
        ours = BASE.replace(entry("old one", "a one"), "")
        theirs = BASE.replace("- a one", "- a one edited")
        self.repo.conflict({LOG: BASE}, {LOG: ours}, {LOG: theirs})
        code, text = run_main("--repo", self.repo.dir)
        self.assertEqual(code, 2, text)
        self.assertIn("removed and the other edited", text)

    def test_other_files_are_left_and_the_log_is_still_mended(self):
        code_file = "src/lib.rs"
        self.repo.conflict({LOG: BASE, code_file: "fn a() {}\n"},
                           {LOG: self.add_top(entry("ours", "o")), code_file: "fn a() { 1 }\n"},
                           {LOG: self.add_top(entry("theirs", "t")), code_file: "fn a() { 2 }\n"})
        before = self.repo.read(code_file)
        code, text = run_main("--repo", self.repo.dir)
        self.assertEqual(code, 2, text)
        self.assertIn("LEFT     src/lib.rs", text)
        self.assertEqual(self.repo.read(code_file), before)
        self.assertEqual(self.repo.unmerged(), [code_file])
        self.assertNotIn(OPEN, self.repo.read(LOG))

    def test_file_created_by_both_sides_is_refused(self):
        self.repo.conflict({"README.md": "x\n"}, {LOG: BASE + entry("ours", "o")}, {LOG: BASE + entry("theirs", "t")})
        code, text = run_main("--repo", self.repo.dir)
        self.assertEqual(code, 2, text)
        self.assertIn("no stage 1", text)

    def test_check_lists_an_unmerged_file_once(self):
        self.repo.conflict({LOG: BASE}, {LOG: self.add_top(entry("ours", "o"))}, {LOG: self.add_top(entry("theirs", "t"))})
        code, text = run_main("--repo", self.repo.dir, "--check")
        self.assertEqual(code, 1, text)
        self.assertEqual(text.count("CONFLICT MARKERS"), 1)

    def test_dry_run_changes_nothing(self):
        self.repo.conflict({LOG: BASE}, {LOG: self.add_top(entry("ours", "o"))}, {LOG: self.add_top(entry("theirs", "t"))})
        before = self.repo.read(LOG)
        code, text = run_main("--repo", self.repo.dir, "--dry-run")
        self.assertEqual(code, 0, text)
        self.assertIn("WOULD MEND", text)
        self.assertEqual(self.repo.read(LOG), before)
        self.assertEqual(self.repo.unmerged(), [LOG])

    def test_no_add_leaves_the_file_unstaged(self):
        self.repo.conflict({LOG: BASE}, {LOG: self.add_top(entry("ours", "o"))}, {LOG: self.add_top(entry("theirs", "t"))})
        code, text = run_main("--repo", self.repo.dir, "--no-add")
        self.assertEqual(code, 0, text)
        self.assertNotIn(OPEN, self.repo.read(LOG))
        self.assertEqual(self.repo.unmerged(), [LOG])

    def test_windows_line_endings_are_kept(self):
        crlf = lambda text: text.replace("\n", "\r\n")  # noqa: E731
        ours, theirs = self.add_top(entry("ours", "o")), self.add_top(entry("theirs", "t"))
        self.repo.conflict({LOG: crlf(BASE)}, {LOG: crlf(ours)}, {LOG: crlf(theirs)})
        code, text = run_main("--repo", self.repo.dir)
        self.assertEqual(code, 0, text)
        merged = self.repo.read(LOG)
        self.assertEqual(merged.count("\n"), merged.count("\r\n"))
        self.assertIn("## 2026-12-22 - ours\r\n", merged)
        self.assertIn("## 2026-12-22 - theirs\r\n", merged)

    def test_both_append_after_a_last_entry_without_final_newline(self):
        base = BASE.rstrip("\n")
        ours, theirs = base + "\n\n" + entry("ours", "o").rstrip("\n"), base + "\n\n" + entry("theirs", "t").rstrip("\n")
        self.repo.conflict({LOG: base}, {LOG: ours}, {LOG: theirs})
        code, text = run_main("--repo", self.repo.dir)
        self.assertEqual(code, 0, text)
        merged = self.repo.read(LOG)
        self.assertIn("- o\n\n## 2026-12-22 - theirs\n", merged)
        self.assertEqual(len(re.findall(r"^## ", merged, flags=re.M)), 4)
        self.assertFalse(mend.has_markers(merged))

    def test_a_version_that_already_holds_markers_is_refused(self):
        broken = BASE + f"{OPEN} HEAD\nx\n{MID}\ny\n{CLOSE} other\n"
        self.repo.conflict({LOG: broken}, {LOG: entry("ours", "o") + broken}, {LOG: entry("theirs", "t") + broken})
        code, text = run_main("--repo", self.repo.dir)
        self.assertEqual(code, 2, text)
        self.assertIn("already contains conflict markers", text)

    def test_no_conflicts_is_a_clean_exit(self):
        self.repo.write("a.txt", "a\n")
        self.repo.commit("one")
        self.assertEqual(run_main("--repo", self.repo.dir)[0], 0)

    def test_outside_a_repository_is_exit_3(self):
        with tempfile.TemporaryDirectory() as plain:
            self.assertEqual(run_main("--repo", plain)[0], 3)


class MendUnitTests(unittest.TestCase):
    def test_split_gives_the_text_back_and_ignores_headings_inside_code_fences(self):
        text = "intro\n\n## one\ntext\n```md\n## not an entry\n```\nmore\n\n## two\n~~~\n## also not\n~~~\n"
        head, entries = mend.split_entries(text, mend.ENTRY_H2)
        self.assertEqual(head + "".join(entries), text)
        self.assertEqual([e.split("\n", 1)[0] for e in entries], ["## one", "## two"])

    def test_unsafe_names_are_rejected(self):
        for name in ("../docs/CHANGELOG.md", "/etc/passwd", "docs\\CHANGELOG.md", "C:/x", "docs//x", "docs/./x", ""):
            self.assertFalse(mend.safe_relative(name), name)
        self.assertTrue(mend.safe_relative("docs/CHANGELOG.md"))

    def test_marker_detection_needs_a_whole_block(self):
        self.assertFalse(mend.has_markers(f"Title\n{MID}\ntext\n"))  # Markdown heading underline
        self.assertFalse(mend.has_markers(f"{OPEN} HEAD\nonly an opening line shown in prose\n"))
        self.assertFalse(mend.has_markers(f"{CLOSE} x\n{MID}\n{OPEN} y\n"))  # wrong order
        self.assertTrue(mend.has_markers(f"a\n{OPEN} HEAD\nx\n{MID}\ny\n{CLOSE} branch\nb\n"))
        self.assertTrue(mend.has_markers(f"{OPEN} HEAD\r\nx\r\n{MID}\r\ny\r\n{CLOSE} b\r\n"))
        # The search/replace edit format of coding agents is not a conflict, but a real block after one still is.
        edit = f"{OPEN} SEARCH\nold\n{MID}\nnew\n{CLOSE} REPLACE\n"
        self.assertFalse(mend.has_markers(edit))
        self.assertTrue(mend.has_markers(edit + f"{OPEN} HEAD\nx\n{MID}\ny\n{CLOSE} b\n"))
        self.assertTrue(mend.has_markers(f"{OPEN} SEARCH\nx\n{MID}\ny\n{CLOSE} some-branch\n"))

    def test_write_refuses_a_link(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder, "real.md")
            target.write_text("keep\n")
            os.makedirs(Path(folder, "docs"))
            try:
                os.symlink(target, Path(folder, "docs/CHANGELOG.md"))
            except (OSError, NotImplementedError):
                self.skipTest("links are not available here")
            with self.assertRaises(mend.Refused):
                mend.write_atomic(folder, "docs/CHANGELOG.md", "replaced\n")
            self.assertEqual(target.read_text(), "keep\n")

    def test_merge_refuses_to_lose_an_entry_changed_by_both(self):
        base = entry("a", "1")
        with self.assertRaises(mend.Refused):
            mend.mend_log(base, base.replace("- 1", "- 2"), base.replace("- 1", "- 3"), mend.ENTRY_H2)

    def test_blank_line_added_to_an_old_entry_beside_a_new_one_is_an_edit_not_a_removal(self):
        # Found on a real merge (2026-12-22): the other side added an entry and one blank line after an old entry.
        # The result was right, but the report said "1 removed". The old entry must count as edited.
        old_a = "## 2026-12-21 - old a\n\n### Fixed\n- a\n"  # no blank line before the next entry
        old_b = entry("old b", "b")
        head = "# Changelog\n\n"
        base = head + old_a + old_b
        ours = head + entry("ours new", "o") + old_a + old_b
        theirs = head + entry("theirs new", "t") + old_a + "\n" + old_b
        text, stats = mend.mend_log(base, ours, theirs, mend.ENTRY_H2)
        self.assertEqual(text, head + entry("ours new", "o") + entry("theirs new", "t") + old_a + "\n" + old_b)
        self.assertEqual((stats["ours_added"], stats["theirs_added"], stats["edited"], stats["removed"]), (1, 1, 1, 0))

    def test_entries_replaced_by_a_different_number_are_still_counted_as_removed(self):
        head = "# Changelog\n\n"
        base = head + entry("old two", "2") + entry("old one", "1") + entry("oldest", "0")
        theirs = head + entry("rewritten", "r") + entry("oldest", "0")
        text, stats = mend.mend_log(base, base, theirs, mend.ENTRY_H2)
        self.assertEqual(text, theirs)
        self.assertEqual((stats["theirs_added"], stats["edited"], stats["removed"]), (1, 0, 2))

    def test_whitespace_edit_on_one_side_and_a_real_edit_on_the_other_is_refused_as_an_edit(self):
        old_a = "## 2026-12-21 - old a\n\n### Fixed\n- a\n"
        base = "# Changelog\n\n" + old_a + entry("old b", "b")
        ours = base.replace("- a\n", "- a, corrected\n")
        theirs = "# Changelog\n\n" + entry("theirs new", "t") + old_a + "\n" + entry("old b", "b")
        with self.assertRaises(mend.Refused) as caught:
            mend.mend_log(base, ours, theirs, mend.ENTRY_H2)
        self.assertIn("both sides changed", str(caught.exception))

    def test_text_that_is_not_a_log_is_refused(self):
        with self.assertRaises(mend.Refused):
            mend.mend_log("plain\n", "plain a\n", "plain b\n", mend.ENTRY_H2)


class CheckTests(unittest.TestCase):
    def test_check_reports_only_real_conflict_blocks(self):
        with tempfile.TemporaryDirectory() as folder:
            repo = Repo(folder)
            repo.write("ok.md", f"Title\n{MID}\nbody\n")
            repo.write("bad.txt", f"a\n{OPEN} HEAD\nx\n{MID}\ny\n{CLOSE} b\n")
            # An archived run may quote markers word for word; the archive is append-only, so it is not read.
            repo.write("HistoryTest/runs/r1/logs/out.log", f"{OPEN} HEAD\nx\n{MID}\ny\n{CLOSE} b\n")
            with open(Path(folder, "blob.bin"), "wb") as handle:
                handle.write(b"\x00\x01" + f"{OPEN} HEAD\n{MID}\n{CLOSE} b\n".encode())
            repo.commit("files")
            code, text = run_main("--repo", folder, "--check")
            self.assertEqual(code, 1, text)
            self.assertIn("CONFLICT MARKERS bad.txt", text)
            self.assertNotIn("ok.md", text)
            self.assertNotIn("blob.bin", text)
            self.assertNotIn("HistoryTest/runs", text)
            self.assertIn("1 tracked file(s)", text)
            repo.write("bad.txt", "fixed\n")
            self.assertEqual(run_main("--repo", folder, "--check")[0], 0)


class IndexTests(unittest.TestCase):
    """The generated HistoryTest index: hand-written text merged, the table rebuilt by the repository's generator."""

    GENERATOR = (
        "import os, sys\n"
        "S, E = '<!-- index:start (generated by scripts/history_test.py index) -->', '<!-- index:end -->'\n"
        "runs = sorted(os.listdir('HistoryTest/runs'))\n"
        "open('HistoryTest/INDEX.csv', 'w', newline='\\n').write('run_id\\n' + ''.join(r + '\\n' for r in runs))\n"
        "t = open('HistoryTest/README.md').read()\n"
        "h, r = t.split(S, 1)\n"
        "open('HistoryTest/README.md', 'w', newline='\\n').write(h + S + '\\n' + ' '.join(runs) + '\\n' + E + r.split(E, 1)[1])\n"
    )

    def files(self, runs, note=""):
        table = " ".join(runs)
        out = {"scripts/history_test.py": self.GENERATOR,
               "HistoryTest/INDEX.csv": "run_id\n" + "".join(r + "\n" for r in runs),
               "HistoryTest/README.md": f"# History\n{note}\n{mend.INDEX_START}\n{table}\n{mend.INDEX_END}\nfooter\n"}
        for run in runs:
            out[f"HistoryTest/runs/{run}/RUN.md"] = run + "\n"
        return out

    def test_index_is_rebuilt_from_the_run_folders(self):
        with tempfile.TemporaryDirectory() as folder:
            repo = Repo(folder)
            self.assertNotEqual(repo.conflict(self.files(["r1"]), self.files(["r1", "r2-ours"], note="ours note"),
                                              self.files(["r1", "r3-theirs"])), 0)
            code, text = run_main("--repo", folder)
            self.assertEqual(code, 0, text)
            self.assertEqual(repo.read("HistoryTest/INDEX.csv"), "run_id\nr1\nr2-ours\nr3-theirs\n")
            readme = repo.read("HistoryTest/README.md")
            self.assertIn("r1 r2-ours r3-theirs", readme)
            self.assertIn("ours note", readme)
            self.assertNotIn(OPEN, readme)
            self.assertEqual(repo.unmerged(), [])

    def test_hand_written_text_changed_by_both_sides_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            repo = Repo(folder)
            repo.conflict(self.files(["r1"], note="base"), self.files(["r1", "r2"], note="ours"),
                          self.files(["r1", "r3"], note="theirs"))
            code, text = run_main("--repo", folder)
            self.assertEqual(code, 2, text)
            self.assertIn("REFUSED  HistoryTest/README.md", text)


if __name__ == "__main__":
    unittest.main()
