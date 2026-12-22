"""Tests for `scripts/rust_toolchain.py` and for the pin in `rust-toolchain.toml` itself.

Purpose:
    The CI job "E2E suite validation" runs every `tests/test_*.py` file with `unittest discover`, so these
    tests are the gate that keeps the pin a pin: `PinInThisRepository` fails as soon as someone writes a
    moving channel name (`stable`) back into `rust-toolchain.toml`, drops a component the lint steps need,
    raises the workspace's minimum Rust above the pinned release, or lets a container file build with another
    release. The other classes test the script's parsing and its rules with made-up files, without network
    and without starting `rustc`.
Inputs: the repository's `rust-toolchain.toml`, `Cargo.toml` and container files; temporary folders; hostile
    sample text.
Outputs: unittest results.
Security: test-only code, never shipped (NIST SP 800-218 PW.8). The hostile inputs check that only exact
    version numbers pass (CWE-20) and that an unreadable manifest is "unknown", never "current" (fail closed).
Dependencies: Python 3.11+ standard library (the CI job uses Python 3.11).
Run: python3 -I -m unittest discover -s tests -p "test_rust_toolchain.py"
"""
import argparse
import contextlib
import datetime
import importlib.util
import io
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
# The script is loaded by path, as the other script tests in this folder do, so `scripts/` needs no package file.
spec = importlib.util.spec_from_file_location("rust_toolchain", ROOT / "scripts/rust_toolchain.py")
rust_toolchain = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = rust_toolchain
spec.loader.exec_module(rust_toolchain)

# Folders that hold no source of this repository (build output, installed packages, archived test runs).
FOLDERS_NOT_SEARCHED = {".git", "target", "node_modules", ".venv", "HistoryTest", "scratch", "dist", "__pycache__"}
# Toolchain files that are allowed besides the root one, as paths from the repository root. Empty on purpose:
# add a path here only together with a note in docs/configuration/rust-toolchain.md that says why that folder
# needs its own compiler.
ALLOWED_EXTRA_TOOLCHAIN_FILES: set[str] = set()

# A cut-down channel manifest with the two fields the script reads and one it must ignore.
MANIFEST = """manifest-version = "2"
date = "2026-12-24"

[pkg.rust]
version = "1.101.0 (0123456789ab 2026-12-21)"

[pkg.cargo]
version = "ignored"
"""

# A made-up image digest; the script checks its form, not its value.
DIGEST = "sha256:" + "0123456789abcdef" * 4
# The image a container file has to start from while the pin is 1.100.1.
GOOD_IMAGE = f"docker.io/library/rust:1.100.1-bookworm@{DIGEST}"


def repo_with(toolchain_text: str, msrv: str = "1.95", image: str = GOOD_IMAGE) -> pathlib.Path:
    """Make a temporary folder that looks like a repository root for the script.

    Args:
        toolchain_text: full content of `rust-toolchain.toml`.
        msrv: value of `[workspace.package] rust-version` in `Cargo.toml`.
        image: the image that every container file of the script's list starts from.
    Returns:
        The folder; the caller's test case removes it through `addCleanup`.
    Security: writes only inside a fresh private temporary folder (CWE-377).
    """
    folder = pathlib.Path(tempfile.mkdtemp(prefix="rust-toolchain-test-"))
    (folder / "rust-toolchain.toml").write_text(toolchain_text, encoding="utf-8")
    (folder / "Cargo.toml").write_text(f'[workspace.package]\nrust-version = "{msrv}"\n', encoding="utf-8")
    for name in rust_toolchain.CONTAINER_FILES:
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"FROM {image} AS build\nRUN cargo build --locked\n", encoding="utf-8")
    return folder


def run_cli(*argv: str) -> tuple[int, str, str]:
    """Run the script's `main` with captured output.

    Returns:
        `(exit code, stdout, stderr)`.
    Security: in-process call; no shell and no child process (CWE-78).
    """
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = rust_toolchain.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class TemporaryRepoCase(unittest.TestCase):
    """Base class: builds throw-away repository folders and removes them after each test."""

    def make_repo(self, toolchain_text: str, msrv: str = "1.95", image: str = GOOD_IMAGE) -> pathlib.Path:
        """Create a folder with the files that the script reads and register its removal."""
        folder = repo_with(toolchain_text, msrv, image)
        # The folder was made by this test a moment ago; nothing else lives in it.
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        return folder


class PinParsing(TemporaryRepoCase):
    """`read_pin` accepts one exact release and refuses everything that moves or is malformed."""

    def test_exact_release_is_read_with_its_components(self):
        repo = self.make_repo('[toolchain]\nchannel = "1.100.1"\ncomponents = ["rustfmt", "clippy"]\n')
        self.assertEqual(rust_toolchain.read_pin(repo), ("1.100.1", ["rustfmt", "clippy"]))

    def test_moving_or_malformed_channels_are_refused(self):
        # SECURITY: none of these may pass as a pin or reach a command line (CWE-20).
        hostile = [
            "stable",
            "beta",
            "nightly",
            "nightly-2026-12-01",
            "1.100",
            "1.100.1-beta.2",
            "1.100.1 ",
            " 1.100.1",
            "1.100.1; rm -rf /",
            "1.100.1\\n1.0.0",
            "$(id)",
            "",
            "99999.1.1",
        ]
        for channel in hostile:
            with self.subTest(channel=channel):
                repo = self.make_repo(f'[toolchain]\nchannel = "{channel}"\n')
                with self.assertRaises(rust_toolchain.PinError):
                    rust_toolchain.read_pin(repo)

    def test_wrong_shapes_are_refused(self):
        for text in ["", "channel = \"1.100.1\"\n", "[toolchain]\nchannel = 1\n", "[toolchain\n",
                     '[toolchain]\nchannel = "1.100.1"\ncomponents = "clippy"\n',
                     '[toolchain]\nchannel = "1.100.1"\ncomponents = [1, 2]\n']:
            with self.subTest(text=text):
                repo = self.make_repo(text)
                with self.assertRaises(rust_toolchain.PinError):
                    rust_toolchain.read_pin(repo)

    def test_missing_file_is_a_pin_error(self):
        repo = self.make_repo('[toolchain]\nchannel = "1.100.1"\n')
        (repo / "rust-toolchain.toml").unlink()
        with self.assertRaises(rust_toolchain.PinError):
            rust_toolchain.read_pin(repo)
        code, _out, err = run_cli("pinned", "--repo", str(repo))
        self.assertEqual(code, rust_toolchain.EXIT_USAGE)
        self.assertIn("rust-toolchain.toml is missing", err)
        self.assertNotIn("Traceback", err)

    def test_a_path_key_is_refused_before_any_compiler_starts(self):
        # `path` would make rustup run a compiler from a local folder; with or without a channel it is refused.
        for text in ['[toolchain]\npath = "/tmp/some-toolchain"\n',
                     '[toolchain]\nchannel = "1.100.1"\npath = "/tmp/some-toolchain"\n']:
            with self.subTest(text=text):
                repo = self.make_repo(text)
                with self.assertRaises(rust_toolchain.PinError):
                    rust_toolchain.read_pin(repo)
                # Without --no-rustc: the refusal must come before `rustc` would be started in that folder.
                code, out, err = run_cli("check", "--repo", str(repo))
                self.assertEqual(code, rust_toolchain.EXIT_USAGE)
                self.assertEqual(out, "")
                self.assertIn("path is not allowed", err)

    def test_a_refused_value_is_printed_as_one_safe_short_line(self):
        hostile = "stable\x1b[2J\nFAKE LOG LINE " + "x" * 5000
        repo = self.make_repo(f'[toolchain]\nchannel = "{hostile.encode("unicode_escape").decode()}"\n')
        code, _out, err = run_cli("pinned", "--repo", str(repo))
        self.assertEqual(code, rust_toolchain.EXIT_USAGE)
        self.assertEqual(err.count("\n"), 1)
        self.assertNotIn("\x1b", err)
        self.assertLess(len(err), 400)

    def test_a_legacy_file_next_to_the_pin_is_refused(self):
        # rustup uses a file named `rust-toolchain` in preference to `rust-toolchain.toml`.
        repo = self.make_repo('[toolchain]\nchannel = "1.100.1"\ncomponents = ["rustfmt", "clippy"]\n')
        (repo / "rust-toolchain").write_text("stable\n", encoding="utf-8")
        with self.assertRaises(rust_toolchain.PinError):
            rust_toolchain.read_pin(repo)
        code, out, err = run_cli("check", "--repo", str(repo), "--no-rustc")
        self.assertEqual(code, rust_toolchain.EXIT_USAGE)
        self.assertNotIn("PASS", out)
        self.assertIn("rustup would use it instead", err)


class MinimumRust(TemporaryRepoCase):
    """The workspace's minimum Rust must not be newer than the pin."""

    def test_comparison(self):
        self.assertTrue(rust_toolchain.msrv_fits("1.95", "1.100.1"))
        self.assertTrue(rust_toolchain.msrv_fits("1.100", "1.100.1"))
        self.assertTrue(rust_toolchain.msrv_fits("1.100.1", "1.100.1"))
        # Numbers compare as numbers: 1.100 is newer than 1.95, which a text comparison would get wrong.
        self.assertFalse(rust_toolchain.msrv_fits("1.101", "1.100.1"))
        self.assertFalse(rust_toolchain.msrv_fits("1.100.2", "1.100.1"))
        self.assertFalse(rust_toolchain.msrv_fits("2.0", "1.100.1"))

    def test_check_fails_when_minimum_is_newer_than_the_pin(self):
        repo = self.make_repo('[toolchain]\nchannel = "1.100.1"\ncomponents = ["rustfmt", "clippy"]\n', msrv="1.101")
        code, out, _err = run_cli("check", "--no-rustc", "--repo", str(repo))
        self.assertEqual(code, rust_toolchain.EXIT_FAILED)
        self.assertIn("raise the pin", out)

    def test_check_fails_when_a_lint_component_is_missing(self):
        repo = self.make_repo('[toolchain]\nchannel = "1.100.1"\ncomponents = ["rustfmt"]\n')
        code, out, _err = run_cli("check", "--no-rustc", "--repo", str(repo))
        self.assertEqual(code, rust_toolchain.EXIT_FAILED)
        self.assertIn("components lack clippy", out)

    def test_check_passes_on_a_good_pin(self):
        repo = self.make_repo('[toolchain]\nchannel = "1.100.1"\ncomponents = ["rustfmt", "clippy"]\n')
        code, out, _err = run_cli("check", "--no-rustc", "--repo", str(repo))
        self.assertEqual(code, rust_toolchain.EXIT_OK)
        self.assertTrue(out.rstrip().endswith("PASS"))

    def test_malformed_minimum_is_a_pin_error(self):
        repo = self.make_repo('[toolchain]\nchannel = "1.100.1"\n', msrv="stable")
        with self.assertRaises(rust_toolchain.PinError):
            rust_toolchain.read_msrv(repo)


class RustcVersionLine(unittest.TestCase):
    """Only rustc's own version line is accepted."""

    def test_release_and_prerelease_lines(self):
        self.assertEqual(rust_toolchain.parse_rustc_version("rustc 1.100.1 (20ddd0171 2026-11-25)\n"), "1.100.1")
        # A beta or nightly compiler keeps its suffix, so it can never equal a pin, which has none.
        self.assertEqual(
            rust_toolchain.parse_rustc_version("rustc 1.101.0-beta.3 (abcdef012 2026-12-01)"), "1.101.0-beta.3"
        )
        self.assertEqual(
            rust_toolchain.parse_rustc_version("rustc 1.102.0-nightly (abcdef012 2026-12-01)"), "1.102.0-nightly"
        )
        self.assertIsNone(rust_toolchain.EXACT_VERSION_RE.fullmatch("1.101.0-beta.3"))

    def test_other_text_is_unknown(self):
        for line in ["", "cargo 1.100.1 (3acc79c0c 2026-11-05)", "rustc stable", "error: toolchain is not installed",
                     "rustc 1.100.1x"]:
            with self.subTest(line=line):
                with self.assertRaises(rust_toolchain.UnknownError):
                    rust_toolchain.parse_rustc_version(line)


class MessageTail(unittest.TestCase):
    """Error text of another program is shortened and made safe before it is printed."""

    def test_keeps_the_last_two_lines(self):
        text = "info: syncing\nerror: toolchain '1.100.1-x86_64-unknown-linux-gnu' is not installed\nhelp: run it\n\n"
        self.assertEqual(
            rust_toolchain.message_tail(text),
            "error: toolchain '1.100.1-x86_64-unknown-linux-gnu' is not installed / help: run it",
        )
        self.assertEqual(rust_toolchain.message_tail(""), "no message")
        self.assertEqual(rust_toolchain.message_tail(" \n\t\n"), "no message")

    def test_control_characters_and_length(self):
        # An escape sequence must not reach the terminal (CWE-150); a long message is cut.
        self.assertEqual(rust_toolchain.message_tail("error: \x1b[31mred\x1b[0m\x07"), "error: ?[31mred?[0m?")
        self.assertEqual(len(rust_toolchain.message_tail("x" * 5000)), 300)
        # The same cleaning is used for every error line the script prints.
        self.assertEqual(rust_toolchain.printable("a\nb\rc\x00d\x9be"), "a?b?c?d?e")
        self.assertEqual(len(rust_toolchain.printable("y" * 5000)), 600)


class Manifest(unittest.TestCase):
    """The channel manifest is untrusted: two fields are read, strictly."""

    def test_version_and_date_are_read(self):
        self.assertEqual(rust_toolchain.parse_stable_manifest(MANIFEST), ("1.101.0", datetime.date(2026, 12, 24)))

    def test_bad_manifests_are_unknown_not_current(self):
        # SECURITY: a manifest that cannot be read must never look like "nothing newer exists" (fail closed).
        bad = [
            "",
            "not toml [",
            'date = "2026-12-24"\n',
            '[pkg.rust]\nversion = "1.101.0 (0123456789ab 2026-12-21)"\n',
            'date = "24.12.2026"\n[pkg.rust]\nversion = "1.101.0 (0123456789ab 2026-12-21)"\n',
            'date = "2026-13-45"\n[pkg.rust]\nversion = "1.101.0 (0123456789ab 2026-12-21)"\n',
            'date = "2026-12-24"\n[pkg.rust]\nversion = "stable"\n',
            'date = "2026-12-24"\n[pkg.rust]\nversion = "1.101.0"\n',
            'date = "2026-12-24"\n[pkg.rust]\nversion = "1.101.0 (0123456789ab 2026-12-21); curl evil"\n',
            'date = 20261224\n[pkg.rust]\nversion = 1\n',
            'date = "2026-12-24"\npkg = "x"\n',
        ]
        for text in bad:
            with self.subTest(text=text):
                with self.assertRaises(rust_toolchain.UnknownError):
                    rust_toolchain.parse_stable_manifest(text)

    def test_the_download_address_is_fixed_and_encrypted(self):
        # SECURITY: one HTTPS address on the official host; no option of the script can change it (CWE-918).
        self.assertEqual(
            rust_toolchain.STABLE_MANIFEST_URL, "https://static.rust-lang.org/dist/channel-rust-stable.toml"
        )
        for option in ["--url", "--manifest-url", "--host", "--insecure"]:
            with self.subTest(option=option):
                with self.assertRaises(SystemExit) as refused:
                    run_cli("freshness", option, "https://example.invalid/manifest.toml")
                self.assertEqual(refused.exception.code, 2)

    def test_redirects_are_refused(self):
        handler = rust_toolchain._NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "http://example.invalid/x"))


class Freshness(TemporaryRepoCase):
    """The pin may trail a new release for a limited number of days, then the check fails."""

    def judge(self, pinned, newest, published, today, limit=14):
        return rust_toolchain.judge_freshness(
            pinned, newest, datetime.date.fromisoformat(published), datetime.date.fromisoformat(today), limit
        )

    def test_states(self):
        self.assertEqual(self.judge("1.100.1", "1.100.1", "2026-11-27", "2026-12-22"), ("current", 25))
        self.assertEqual(self.judge("1.100.1", "1.101.0", "2026-12-24", "2026-12-24"), ("behind", 0))
        self.assertEqual(self.judge("1.100.1", "1.101.0", "2026-12-24", "2027-01-07"), ("behind", 14))
        self.assertEqual(self.judge("1.100.1", "1.101.0", "2026-12-24", "2027-01-08"), ("stale", 15))
        # A point release counts like any other newer release.
        self.assertEqual(self.judge("1.100.1", "1.100.2", "2026-12-10", "2026-12-30"), ("stale", 20))
        # 1.100 is newer than 1.99: numbers, not text.
        self.assertEqual(self.judge("1.99.0", "1.100.1", "2026-11-27", "2026-11-28"), ("behind", 1))
        self.assertEqual(self.judge("1.101.0", "1.100.1", "2026-11-27", "2026-12-25"), ("ahead", 28))
        # A limit of 0 days means the pin must follow on the release day.
        self.assertEqual(self.judge("1.100.1", "1.101.0", "2026-12-24", "2026-12-25", limit=0), ("stale", 1))

    def test_two_feature_releases_behind_is_stale_whatever_the_dates(self):
        # The manifest only gives the date of the newest release, so each new release restarts the day
        # count. Without the distance rule a pin could stay "a little behind" for ever.
        self.assertEqual(self.judge("1.100.1", "1.102.0", "2027-02-04", "2027-02-04"), ("stale", 0))
        self.assertEqual(self.judge("1.100.1", "1.102.0", "2027-02-04", "2027-02-04", limit=365), ("stale", 0))
        self.assertEqual(self.judge("1.100.1", "1.103.1", "2027-03-20", "2027-03-21"), ("stale", 1))
        # One feature release behind is judged by the age of the newest release alone.
        self.assertEqual(self.judge("1.100.1", "1.101.2", "2027-01-20", "2027-01-21"), ("behind", 1))
        # A newer first number (a future Rust 2) is always stale.
        self.assertEqual(self.judge("1.100.1", "2.0.0", "2027-01-20", "2027-01-20"), ("stale", 0))
        self.assertEqual(rust_toolchain.feature_releases_behind("1.100.1", "1.100.3"), 0)
        self.assertEqual(rust_toolchain.feature_releases_behind("1.100.1", "1.101.0"), 1)
        self.assertEqual(rust_toolchain.feature_releases_behind("1.100.1", "1.102.0"), 2)
        self.assertEqual(rust_toolchain.feature_releases_behind("1.102.0", "1.100.1"), 0)
        self.assertEqual(rust_toolchain.feature_releases_behind("2.0.0", "1.100.1"), 0)

    def test_a_manifest_date_after_today_counts_as_published_today(self):
        # A clock that is behind (or an old --today) must not give a negative age.
        self.assertEqual(self.judge("1.100.1", "1.101.0", "2026-12-24", "2026-12-20"), ("behind", 0))

    def test_command_line_with_a_manifest_copy(self):
        repo = self.make_repo('[toolchain]\nchannel = "1.100.1"\ncomponents = ["rustfmt", "clippy"]\n')
        manifest = repo / "manifest.toml"
        manifest.write_text(MANIFEST, encoding="utf-8")
        base = ("freshness", "--repo", str(repo), "--manifest-file", str(manifest))
        code, out, _err = run_cli(*base, "--today", "2026-12-30")
        self.assertEqual(code, rust_toolchain.EXIT_OK)
        self.assertIn("raise the pin within 8 day(s)", out)
        code, out, _err = run_cli(*base, "--today", "2027-01-20")
        self.assertEqual(code, rust_toolchain.EXIT_FAILED)
        self.assertIn("STALE", out)
        self.assertIn("docs/configuration/rust-toolchain.md", out)
        # A longer limit is allowed, up to a year.
        code, _out, _err = run_cli(*base, "--today", "2027-01-20", "--max-age-days", "60")
        self.assertEqual(code, rust_toolchain.EXIT_OK)
        # No limit helps once the pin is two feature releases behind.
        two_ahead = MANIFEST.replace("1.101.0", "1.102.0").replace("2026-12-24", "2027-02-04")
        manifest.write_text(two_ahead, encoding="utf-8")
        code, out, _err = run_cli(*base, "--today", "2027-02-04", "--max-age-days", "365")
        self.assertEqual(code, rust_toolchain.EXIT_FAILED)
        self.assertIn("STALE the pin is 2 feature releases behind", out)

    def test_unreadable_manifest_copy_is_unknown(self):
        repo = self.make_repo('[toolchain]\nchannel = "1.100.1"\n')
        manifest = repo / "manifest.toml"
        manifest.write_text("garbage [", encoding="utf-8")
        code, out, err = run_cli("freshness", "--repo", str(repo), "--manifest-file", str(manifest))
        self.assertEqual(code, rust_toolchain.EXIT_UNKNOWN)
        self.assertNotIn("PASS", out)
        self.assertIn("UNKNOWN", err)

    def test_option_values_are_range_checked(self):
        for value in ["-1", "366", "9999", "1.5", "abc", ""]:
            with self.subTest(value=value):
                with self.assertRaises(argparse.ArgumentTypeError):
                    rust_toolchain.day_count(value)
        self.assertEqual(rust_toolchain.day_count("0"), 0)
        self.assertEqual(rust_toolchain.day_count("365"), 365)
        for value in ["2026-02-30", "26-12-22", "2026/12/22", "today"]:
            with self.subTest(value=value):
                with self.assertRaises(argparse.ArgumentTypeError):
                    rust_toolchain.iso_date(value)


class ContainerFiles(TemporaryRepoCase):
    """A container file has to build with the official Rust image of the pinned release, named by digest."""

    PIN = '[toolchain]\nchannel = "1.100.1"\ncomponents = ["rustfmt", "clippy"]\n'

    def test_the_image_of_the_pinned_release_is_accepted(self):
        for image in [
            f"rust:1.100.1@{DIGEST}",
            f"rust:1.100.1-bookworm@{DIGEST}",
            f"rust:1.100.1-slim-bookworm@{DIGEST}",
            f"rust:1.100.1-alpine3.23@{DIGEST}",
            GOOD_IMAGE,
        ]:
            with self.subTest(image=image):
                self.assertIsNone(rust_toolchain.judge_rust_image(image, "1.100.1"))

    def test_every_other_image_is_refused(self):
        # SECURITY: a tag without a digest can be moved to other code (CWE-829); a name outside the official
        # image, a variable or a cut digest cannot be judged at all. None of them may pass.
        for image in [
            "rust",
            "rust:latest",
            "rust:1",
            "rust:1-bookworm",
            "rust:1.100.1-bookworm",
            f"rust:1.100@{DIGEST}",
            f"rust:1-bookworm@{DIGEST}",
            f"rust:nightly@{DIGEST}",
            f"rust@{DIGEST}",
            f"rustlang/rust:nightly-2026-12-01@{DIGEST}",
            f"docker.io/example/rust:1.100.1@{DIGEST}",
            f"registry.example.invalid/library/rust:1.100.1@{DIGEST}",
            f"example/rust-musl:1.100.1@{DIGEST}",
            "rust:1.100.1-bookworm@sha256:0123456789abcdef",
            f"rust:1.100.1-bookworm@{DIGEST}0",
            f"rust:1.100.1-bookworm@{DIGEST.upper()}",
            f"rust:1.100.1-bookworm;id@{DIGEST}",
            f"rust:1.100.10-bookworm@{DIGEST}",
            f"rust:1.90.0-bookworm@{DIGEST}",
            f"rust:1.101.0-bookworm@{DIGEST}",
            "${BASE}",
            f"rust:${{VERSION}}-bookworm@{DIGEST}",
        ]:
            with self.subTest(image=image):
                self.assertIsInstance(rust_toolchain.judge_rust_image(image, "1.100.1"), str)
        # A wrong release gets its own sentence, because the digest has to change together with the tag.
        self.assertIn(
            "brings Rust 1.90.0, but rust-toolchain.toml pins 1.100.1; change the tag and the digest",
            rust_toolchain.judge_rust_image(f"rust:1.90.0-bookworm@{DIGEST}", "1.100.1"),
        )

    def test_lines_are_read_the_way_the_image_build_reads_them(self):
        text = f"""# syntax=docker/dockerfile:1.7
# FROM rust:1 in a comment is not an instruction
FROM node:22-bookworm-slim AS js
from \\
    # a comment inside a joined line
    --platform=$BUILDPLATFORM \\
    {GOOD_IMAGE} \\
    as Rust
RUN echo FROM rust:1
FROM rust AS second
COPY --from=rust /a /b
FROM ${{OTHER}}
FROM example/RUST-tools
"""
        self.assertEqual(
            rust_toolchain.rust_images(text), [(4, GOOD_IMAGE), (12, "${OTHER}"), (13, "example/RUST-tools")]
        )
        # `rust` above is the earlier stage; without that stage the same word is the image.
        self.assertEqual(rust_toolchain.rust_images("FROM rust AS second\n"), [(1, "rust")])
        # A file that ends in the middle of a joined line is still looked at.
        self.assertEqual(rust_toolchain.rust_images("FROM \\\n  rust:1 \\\n"), [(1, "rust:1")])
        self.assertEqual(rust_toolchain.rust_images(""), [])

    def test_a_from_line_that_is_not_understood_stops_the_check(self):
        for line in ["FROM", "FROM rust:1 AS", "FROM rust:1 rust:2", "FROM --platform rust:1 AS x y"]:
            with self.subTest(line=line):
                repo = self.make_repo(self.PIN)
                (repo / rust_toolchain.CONTAINER_FILES[0]).write_text(line + "\n", encoding="utf-8")
                code, out, err = run_cli("check", "--no-rustc", "--repo", str(repo))
                self.assertEqual(code, rust_toolchain.EXIT_USAGE)
                self.assertNotIn("PASS", out)
                self.assertIn(f"{rust_toolchain.CONTAINER_FILES[0]}, line 1: a FROM line", err)

    def test_a_missing_or_unreadable_file_is_an_error_and_not_nothing_to_check(self):
        # The weekly workflow downloads single files. One that it forgot must not look like a pass.
        manifest = pathlib.Path("manifest.toml")
        for name in rust_toolchain.CONTAINER_FILES:
            for change in ("missing", "huge", "binary"):
                with self.subTest(name=name, change=change):
                    repo = self.make_repo(self.PIN)
                    path = repo / name
                    if change == "missing":
                        path.unlink()
                    elif change == "huge":
                        path.write_text("#" * (1024 * 1024 + 1), encoding="utf-8")
                    else:
                        path.write_bytes(b"FROM \xff\xfe\n")
                    (repo / manifest).write_text(MANIFEST.replace("1.101.0", "1.100.1"), encoding="utf-8")
                    for command in (("check", "--no-rustc"), ("freshness", "--manifest-file", str(repo / manifest))):
                        code, out, err = run_cli(*command, "--repo", str(repo))
                        self.assertEqual(code, rust_toolchain.EXIT_USAGE)
                        self.assertNotIn("PASS", out)
                        self.assertIn(name, err)

    def test_a_listed_file_without_a_rust_image_is_a_problem(self):
        repo = self.make_repo(self.PIN, image="debian:bookworm")
        code, out, _err = run_cli("check", "--no-rustc", "--repo", str(repo))
        self.assertEqual(code, rust_toolchain.EXIT_FAILED)
        self.assertEqual(out.count("no Rust image found"), len(rust_toolchain.CONTAINER_FILES))

    def test_both_commands_fail_when_a_container_file_is_behind(self):
        repo = self.make_repo(self.PIN)
        manifest = repo / "manifest.toml"
        manifest.write_text(MANIFEST.replace("1.101.0", "1.100.1"), encoding="utf-8")
        fresh = ("freshness", "--manifest-file", str(manifest), "--repo", str(repo))
        code, out, _err = run_cli(*fresh)
        self.assertEqual(code, rust_toolchain.EXIT_OK)
        self.assertIn("containers     " + ", ".join(rust_toolchain.CONTAINER_FILES), out)
        # One file is left behind; the pin itself is the newest release.
        name = rust_toolchain.CONTAINER_FILES[-1]
        (repo / name).write_text(f"# builder\nFROM rust:1.90.0-bookworm@{DIGEST} AS build\n", encoding="utf-8")
        code, out, _err = run_cli(*fresh)
        self.assertEqual(code, rust_toolchain.EXIT_FAILED)
        self.assertIn(f"STALE {name}, line 2: the image rust:1.90.0-bookworm@", out)
        self.assertNotIn("PASS", out)
        code, out, _err = run_cli("check", "--no-rustc", "--repo", str(repo))
        self.assertEqual(code, rust_toolchain.EXIT_FAILED)
        self.assertIn(f"FAIL  {name}, line 2:", out)
        # A stale pin and a stale container file are reported in the same run.
        manifest.write_text(MANIFEST, encoding="utf-8")
        code, out, _err = run_cli(*fresh, "--today", "2027-01-20")
        self.assertEqual((code, out.count("STALE ")), (rust_toolchain.EXIT_FAILED, 2))

    def test_text_from_a_container_file_is_printed_as_one_safe_line(self):
        # SECURITY: an escape sequence or a very long name must not reach a terminal or a log (CWE-150, CWE-117).
        repo = self.make_repo(self.PIN, image="rust:\x1b[31m" + "x" * 5000)
        code, out, _err = run_cli("check", "--no-rustc", "--repo", str(repo))
        self.assertEqual(code, rust_toolchain.EXIT_FAILED)
        self.assertNotIn("\x1b", out)
        self.assertLess(max(len(line) for line in out.splitlines()), 700)


class PinInThisRepository(unittest.TestCase):
    """The repository's own files: this is the CI gate that keeps `rust-toolchain.toml` a real pin."""

    def test_rust_toolchain_toml_names_one_exact_release(self):
        version, components = rust_toolchain.read_pin(ROOT)
        self.assertRegex(version, r"^[0-9]+\.[0-9]+\.[0-9]+$")
        for name in rust_toolchain.REQUIRED_COMPONENTS:
            self.assertIn(name, components)

    def test_minimum_rust_is_not_newer_than_the_pin(self):
        version, _components = rust_toolchain.read_pin(ROOT)
        self.assertTrue(rust_toolchain.msrv_fits(rust_toolchain.read_msrv(ROOT), version))

    def test_file_checks_pass_from_the_command_line(self):
        code, out, err = run_cli("check", "--no-rustc")
        self.assertEqual((code, err), (rust_toolchain.EXIT_OK, ""), out)

    def test_no_second_toolchain_file_overrides_the_pin(self):
        # rustup takes the toolchain file closest to the working directory, so a second file in a sub-folder
        # would quietly change the compiler for that part of the repository ("one place" would no longer hold).
        found = []
        for folder, folders, files in os.walk(ROOT):
            # Build output, package folders and archived runs are not source; skipping them keeps this fast.
            folders[:] = [name for name in folders if name not in FOLDERS_NOT_SEARCHED]
            for name in files:
                if name in ("rust-toolchain.toml", "rust-toolchain"):
                    found.append(pathlib.Path(folder, name).relative_to(ROOT).as_posix())
        self.assertEqual(sorted(found), sorted({"rust-toolchain.toml"} | ALLOWED_EXTRA_TOOLCHAIN_FILES))

    def test_every_container_file_builds_with_the_pinned_release(self):
        version, _components = rust_toolchain.read_pin(ROOT)
        self.assertEqual(rust_toolchain.container_problems(ROOT, version), [])

    def test_no_container_file_with_rust_is_missing_from_the_list(self):
        # The script checks a fixed list, so a new container file has to be added there (and to the download list of
        # the weekly workflow, see tests/test_rust_pin_age_workflow.py).
        found = []
        for folder, folders, files in os.walk(ROOT):
            folders[:] = [name for name in folders if name not in FOLDERS_NOT_SEARCHED]
            for name in files:
                if re.search(r"(^|\.)(dockerfile|containerfile)(\.|$)", name.lower()) is None:
                    continue
                path = pathlib.Path(folder, name)
                text = path.read_text(encoding="utf-8", errors="replace")
                # `cargo` or `rustup` in the text: Rust that was installed in another way than with the image.
                if rust_toolchain.rust_images(text) or re.search(r"\b(cargo|rustup)\b", text):
                    found.append(path.relative_to(ROOT).as_posix())
        self.assertEqual(sorted(found), sorted(rust_toolchain.CONTAINER_FILES))

    @unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "needs a POSIX shell")
    def test_the_image_build_stops_when_the_image_brings_another_compiler(self):
        # The digest decides which image is used and the tag is only a label, so the text check above cannot see a digest
        # of another release. Each container file therefore compares the compiler in the image with the pin while it
        # builds. Here that very line runs with a stand-in for `rustc`.
        version, _components = rust_toolchain.read_pin(ROOT)
        for name in rust_toolchain.CONTAINER_FILES:
            lines = [line for _number, line in rust_toolchain.container_lines((ROOT / name).read_text(encoding="utf-8"))]
            image = next(i for i, line in enumerate(lines) if line.startswith("FROM docker.io/library/rust:"))
            # Directly after the FROM line, before anything is compiled or downloaded.
            self.assertEqual(lines[image + 1], "COPY rust-toolchain.toml /tmp/rust-pin.toml", name)
            guard = lines[image + 2]
            self.assertTrue(guard.startswith("RUN tr -d '\\r' < /tmp/rust-pin.toml | grep -Fxq "), f"{name}: {guard}")
            with tempfile.TemporaryDirectory() as folder:
                pin = pathlib.Path(folder) / "rust-pin.toml"
                script = guard.removeprefix("RUN ").replace("/tmp/rust-pin.toml", str(pin))
                fake = pathlib.Path(folder) / "rustc"
                for printed, line_end, expected in [
                    (f"rustc {version} (0123456789 2026-11-25)", b"\n", 0),
                    # A checkout on Windows can end every line with a carriage return as well.
                    (f"rustc {version} (0123456789 2026-11-25)", b"\r\n", 0),
                    ("rustc 1.90.0 (0123456789 2025-09-14)", b"\n", 1),
                    (f"rustc {version}0 (0123456789 2026-11-25)", b"\n", 1),
                    (f"rustc {version}-nightly (0123456789 2026-11-25)", b"\n", 1),
                    ("", b"\n", 1),
                ]:
                    with self.subTest(name=name, printed=printed, line_end=line_end):
                        pin.write_bytes((ROOT / "rust-toolchain.toml").read_bytes().replace(b"\r\n", b"\n").replace(b"\n", line_end))
                        fake.write_text(f"#!/bin/sh\necho '{printed}'\n", encoding="utf-8")
                        fake.chmod(0o755)
                        # SECURITY: the text comes from a reviewed file of this repository, and only the temporary
                        # folder and the system folders are searched for programs (CWE-78, CWE-427).
                        done = subprocess.run(
                            ["sh", "-c", script], env={"PATH": f"{folder}{os.pathsep}/usr/bin{os.pathsep}/bin"},
                            capture_output=True, text=True, timeout=30, check=False,
                        )
                        self.assertEqual(done.returncode, expected, done.stderr)


if __name__ == "__main__":
    unittest.main()
