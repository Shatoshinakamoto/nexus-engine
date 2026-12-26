"""Checks the weekly workflow that reports an old Rust pin (`.github/workflows/rust-pin-age.yml`).

Purpose: the workflow must stay what it was agreed to be on 2026-12-22: one short job that only reads, runs once a
week, fails with a clear sentence when the pinned Rust release or a container file is out of date, and changes nothing.
These tests fail when someone gives it more rights, another trigger, a looser age limit, or an action that is not
pinned, and when it does not download a file that the check needs. The shell part of the workflow is also run here with
a stand-in for the check script, one time for each exit code, so "fails with a clear message" is tried and not only read.

Input: the workflow file of this checkout, read as text, and the list of container files in the check script; for the
shell part a fake `python3` in a temporary folder.
No network, no GitHub account. Output: unittest results.
Run: `python3 -m unittest tests.test_rust_pin_age_workflow` from the repository root.

Security: keeps least privilege (NIST SP 800-53 AC-6), pinned actions (CWE-829, NIST SP 800-161 SR-3) and the
fail-closed rule (a check that could not run is a failure, NIST SP 800-53 SI-2) from being loosened by accident.
The shell text comes from the reviewed workflow file, never from user input (CWE-78).

Dependencies: standard library only. The file is read without a YAML package, because the CI job that runs these
tests does not install one (the same choice as in tests/test_ci_concurrency.py).
"""
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/rust-pin-age.yml'
# The one command the job may run, exactly. An option such as --max-age-days, --today or --manifest-file would
# change what "out of date" means without touching the script or its own tests.
CHECK_COMMAND = 'python3 -I scripts/rust_toolchain.py freshness'
# The check script, loaded by path for its list of container files (the other script tests load scripts the same way).
SCRIPT = ROOT / 'scripts/rust_toolchain.py'
spec = importlib.util.spec_from_file_location('rust_toolchain_for_workflow', SCRIPT)
rust_toolchain = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = rust_toolchain
spec.loader.exec_module(rust_toolchain)
# Everything the check reads or runs, as paths from the repository root.
NEEDED_FILES = ['rust-toolchain.toml', *rust_toolchain.CONTAINER_FILES, 'scripts/rust_toolchain.py']


def code_lines(text):
    """Return the lines of a workflow without comments and blank lines, trailing blanks removed.

    text: the whole file. A `#` starts a comment at the start of a line or after a space; the workflow holds no `#`
    inside a value, and `test_no_hash_inside_a_value` keeps that true, so nothing real is cut off.
    """
    kept = []
    for line in text.splitlines():
        line = re.split(r'(?:^|\s)#', line, maxsplit=1)[0].rstrip()
        if line:
            kept.append(line)
    return kept


def run_script(text):
    """Return the shell text of the only `run: |` step, with its indentation removed.

    Raises AssertionError when there is not exactly one such step, so a second script cannot slip in unseen.
    """
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines) if re.fullmatch(r'\s*(- )?run:.*', line)]
    if len(starts) != 1 or lines[starts[0]].strip() != 'run: |':
        raise AssertionError('expected exactly one "run: |" step, found %r' % [lines[i] for i in starts])
    indent = len(lines[starts[0]]) - len(lines[starts[0]].lstrip())
    body = []
    for line in lines[starts[0] + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return textwrap.dedent('\n'.join(body)) + '\n'


class RightsAndTriggers(unittest.TestCase):
    """What may start the workflow and what it may touch."""

    @classmethod
    def setUpClass(cls):
        """Read the workflow once; every test only looks at its text."""
        cls.text = WORKFLOW.read_text(encoding='utf-8')
        cls.lines = code_lines(cls.text)

    def test_no_hash_inside_a_value(self):
        # `code_lines` treats " #" as the start of a comment; a quoted "#" would make it blind for the rest.
        for line in self.text.splitlines():
            if not line.lstrip().startswith('#'):
                self.assertNotRegex(line, r'["\'][^"\']*\s#[^"\']*["\']')

    def test_it_may_only_read_the_repository(self):
        # SECURITY: nothing at the top level, `contents: read` in the job, and no other permission line (AC-6).
        self.assertIn('permissions: {}', self.lines)
        where = self.lines.index('    permissions:')
        self.assertEqual(self.lines[where + 1], '      contents: read')
        self.assertFalse(self.lines[where + 2].startswith('      '), self.lines[where + 2])
        self.assertEqual(sum('permissions' in line for line in self.lines), 2)
        self.assertFalse([line for line in self.lines if re.search(r':\s*write(-all)?\b', line)])

    def test_it_uses_no_secret_and_no_token(self):
        joined = '\n'.join(self.lines)
        for word in ('secrets.', 'github.token', 'GH_TOKEN', 'GITHUB_TOKEN', '${{'):
            with self.subTest(word=word):
                self.assertNotIn(word, joined)
        self.assertIn('          persist-credentials: false', self.lines)

    def test_only_a_schedule_a_person_or_a_pull_request_starts_it(self):
        start = self.lines.index('on:')
        rest = self.lines[start + 1:]
        block = rest[:next(i for i, line in enumerate(rest) if not line.startswith(' '))]
        events = [line.strip().rstrip(':') for line in block if re.match(r'  \S', line)]
        # SECURITY: `pull_request_target` or `workflow_run` would run a stranger's code with this repository's
        # rights (CWE-829). A `push` trigger would run on every push to main, which comes every few minutes.
        self.assertEqual(sorted(events), ['pull_request', 'schedule', 'workflow_dispatch'])

    def test_it_runs_once_a_week_and_not_at_the_full_hour(self):
        crons = [line.split('cron:', 1)[1].strip().strip('"\'') for line in self.lines if 'cron:' in line]
        self.assertEqual(len(crons), 1, crons)
        minute, hour, day_of_month, month, day_of_week = crons[0].split()
        # GitHub delays or drops scheduled runs at the start of an hour when it is busy.
        self.assertIn(int(minute), range(1, 60))
        self.assertIn(int(hour), range(0, 24))
        self.assertEqual((day_of_month, month), ('*', '*'))
        # Friday: stable releases come out on Thursdays, so day 15 after a release is a Friday.
        self.assertEqual(day_of_week, '5')

    def test_the_only_action_is_the_checkout_pinned_to_a_commit(self):
        uses = [line.split('uses:', 1)[1].strip() for line in self.lines if 'uses:' in line]
        self.assertEqual(len(uses), 1, uses)
        self.assertRegex(uses[0], r'\Aactions/checkout@[0-9a-f]{40}\Z')

    def test_it_downloads_every_file_that_the_check_reads_and_nothing_else(self):
        # Without this a container file that is added to the script's list would turn the weekly run red with "missing"
        # only days later. SECURITY: fewer files on the runner is also less to go wrong (NIST SP 800-53 CM-7).
        start = self.lines.index('          sparse-checkout: |')
        end = self.lines.index('          sparse-checkout-cone-mode: false')
        self.assertEqual(sorted(line.strip() for line in self.lines[start + 1:end]), sorted('/' + f for f in NEEDED_FILES))

    def test_a_pull_request_that_changes_one_of_these_files_starts_it(self):
        start = self.lines.index('    paths:')
        listed = []
        for line in self.lines[start + 1:]:
            if not line.startswith('      - '):
                break
            listed.append(line.strip().removeprefix('- ').strip('"'))
        self.assertEqual(sorted(listed), sorted(['.github/workflows/rust-pin-age.yml', *NEEDED_FILES]))

    def test_the_job_has_a_short_time_limit(self):
        limits = [int(line.split(':', 1)[1]) for line in self.lines if line.strip().startswith('timeout-minutes:')]
        self.assertEqual(len(limits), 1)
        self.assertLessEqual(limits[0], 5)

    def test_it_only_runs_the_check_with_its_normal_limit(self):
        script = code_lines(run_script(self.text))
        # `git`, `gh`, `curl` or a second program would let the job do more than compare and report.
        commands = [line.strip() for line in script if re.match(r'\s*(python3|git|gh|curl|wget|cargo|rustup|sed)\b', line)]
        self.assertEqual(commands, [CHECK_COMMAND + ' || code=$?'])


@unittest.skipUnless(shutil.which('bash') and os.name == 'posix', 'needs bash on a POSIX system')
class WhatThePersonSees(unittest.TestCase):
    """Runs the workflow's own shell text with a stand-in for the check script."""

    def run_with(self, exit_code):
        """Run the step with a fake `python3` that prints one line and ends with `exit_code`.

        Returns the finished process. The fake records its arguments, so the test sees what the step really called.
        SECURITY: runs without a shell string, in a new temporary folder, with only that folder and the system
        folders on PATH (CWE-78, CWE-427).
        """
        script = run_script(WORKFLOW.read_text(encoding='utf-8'))
        with tempfile.TemporaryDirectory() as folder:
            fake = Path(folder) / 'python3'
            fake.write_text('#!/bin/sh\necho "fake check called with: $*"\nexit %d\n' % exit_code, encoding='utf-8')
            fake.chmod(0o755)
            # GitHub starts a `run` step as `bash -e {0}`; the step sets the stricter options itself.
            return subprocess.run([shutil.which('bash'), '-e', '-c', script], cwd=folder, text=True,
                                  capture_output=True, timeout=30, check=False,
                                  env={'PATH': folder + os.pathsep + '/usr/bin:/bin'})

    def test_a_current_pin_passes_without_an_error_line(self):
        done = self.run_with(0)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn('fake check called with: -I scripts/rust_toolchain.py freshness', done.stdout)
        self.assertNotIn('::error', done.stdout)

    def test_an_old_pin_fails_and_says_what_to_do(self):
        done = self.run_with(1)
        self.assertEqual(done.returncode, 1)
        self.assertIn('::error file=rust-toolchain.toml,title=The pinned Rust release or a container file is out of date::',
                      done.stdout)
        self.assertIn('docs/configuration/rust-toolchain.md', done.stdout)

    def test_not_knowing_is_a_failure_with_its_own_sentence(self):
        done = self.run_with(3)
        self.assertEqual(done.returncode, 3)
        self.assertIn('::error title=Could not find the newest Rust release::', done.stdout)
        self.assertNotIn('out of date', done.stdout)

    def test_every_other_result_fails_too(self):
        # 2 is a broken pin file; 127 is a missing program. Neither may look like a pass (fail closed).
        for code in (2, 127):
            with self.subTest(code=code):
                done = self.run_with(code)
                self.assertEqual(done.returncode, code)
                self.assertIn('::error file=rust-toolchain.toml,title=The Rust pin could not be read::', done.stdout)

    def test_the_real_script_gives_these_exit_codes(self):
        # Ties the numbers in the workflow to the script: a pin one feature release behind for 14 days passes, for
        # 15 days fails with 1, and an unreadable manifest gives 3.
        manifest = 'date = "2026-12-24"\n[pkg.rust]\nversion = "1.101.0 (0123456789 2026-12-20)"\n'
        cases = (('2027-01-07', manifest, 0), ('2027-01-08', manifest, 1), ('2027-01-08', 'not a manifest', 3))
        with tempfile.TemporaryDirectory() as folder:
            repo = Path(folder) / 'repo'
            repo.mkdir()
            (repo / 'rust-toolchain.toml').write_text(
                '[toolchain]\nchannel = "1.100.1"\ncomponents = ["rustfmt", "clippy"]\n', encoding='utf-8')
            for name in rust_toolchain.CONTAINER_FILES:
                (repo / name).parent.mkdir(parents=True, exist_ok=True)
                (repo / name).write_text('FROM rust:1.100.1-bookworm@sha256:%s\n' % ('0' * 64), encoding='utf-8')
            copy = Path(folder) / 'manifest.toml'

            def check(day):
                """Run the real script on the made-up repository as of `day` and return the finished process."""
                return subprocess.run(
                    [shutil.which('python3'), '-I', str(SCRIPT), 'freshness', '--repo', str(repo),
                     '--manifest-file', str(copy), '--today', day],
                    text=True, capture_output=True, timeout=60, check=False)

            for day, text, expected in cases:
                with self.subTest(day=day, expected=expected):
                    copy.write_text(text, encoding='utf-8')
                    done = check(day)
                    self.assertEqual(done.returncode, expected, done.stdout + done.stderr)
            # A container file of another release gives 1 too, and one that was not downloaded gives 2.
            copy.write_text(manifest, encoding='utf-8')
            container = repo / rust_toolchain.CONTAINER_FILES[0]
            container.write_text('FROM rust:1.99.0-bookworm@sha256:%s\n' % ('0' * 64), encoding='utf-8')
            self.assertEqual(check('2027-01-07').returncode, 1)
            container.unlink()
            self.assertEqual(check('2027-01-07').returncode, 2)


if __name__ == '__main__':
    unittest.main()
