"""Checks what starts a CI run and which runs a newer push may cancel (`.github/workflows/ci.yml`).

Purpose: keep results coming for `main`. From 2026-12-21 to 2026-12-22 the workflow cancelled the running CI run
on every push to `main`. Pushes came faster than a run finishes, so 95 of the 99 newest runs were cancelled and
nobody could see whether `main` still built and passed its tests. The workflow now cancels older runs on every ref
except `main`; these tests fail if that is changed back, or if a job loses the time limit that stops a stuck run
now that a newer push no longer does. They also keep each commit from being tested twice: pushes start a run on
`main` only, every other branch is tested through its pull request or by hand.

Input: the workflow file of this checkout, read as text. No network, no GitHub account, nothing is executed.
Output: unittest results. Run: `python3 -m unittest tests.test_ci_concurrency` from the repository root.

Security: a test signal that silently stops is a missed failure (NIST SP 800-218 PW.8, NIST SP 800-53 SA-11).
The expression is compared with one fixed form and never evaluated as code (CWE-95).

Dependencies: standard library only. The file is not loaded with a YAML package, because the CI job that runs
these tests does not install one, and a new package for four lines is not worth its supply-chain risk.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/ci.yml'

# The one accepted form: cancel everywhere except on one named ref. Group 1 is that ref.
EXCEPT_ONE_REF = re.compile(r"\$\{\{ github\.ref != '(refs/heads/[A-Za-z0-9._/-]+)' \}\}")


def block(text, key):
    """Return the settings directly under a top-level `key:` of a workflow as a dict of strings.

    text: the whole workflow file. key: the top-level key, for example `concurrency`.
    Comments and blank lines are skipped. The block ends at the next line that is not indented.
    Raises AssertionError when the key is missing or is there twice, so a renamed or doubled block fails the test
    instead of passing it (fail closed).
    """
    starts = [i for i, line in enumerate(text.splitlines()) if line.rstrip() == key + ':']
    if len(starts) != 1:
        raise AssertionError('expected one top-level %r block, found %d' % (key, len(starts)))
    found = {}
    for line in text.splitlines()[starts[0] + 1:]:
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if not line.startswith(' '):
            break
        name, _, value = line.strip().partition(':')
        found[name] = value.strip()
    return found


def cancels(setting, ref):
    """Say whether a newer push cancels the running run on `ref`, for a `cancel-in-progress` value.

    setting: the text of the value in the workflow. ref: a full ref such as `refs/heads/main`.
    Returns True or False. Raises AssertionError for any form this test does not know: an unknown expression must
    be read by a person and added here, not guessed.
    """
    if setting in ('true', 'false'):
        return setting == 'true'
    match = EXCEPT_ONE_REF.fullmatch(setting)
    if not match:
        raise AssertionError('unknown cancel-in-progress form: %r' % setting)
    return ref != match.group(1)


class CiConcurrencyTests(unittest.TestCase):
    """The rules themselves, checked against the workflow file of this checkout."""

    @classmethod
    def setUpClass(cls):
        """Read the workflow once; every test only looks at its text."""
        cls.text = WORKFLOW.read_text(encoding='utf-8')
        cls.concurrency = block(cls.text, 'concurrency')

    def test_a_running_run_on_main_is_left_to_finish(self):
        self.assertFalse(cancels(self.concurrency['cancel-in-progress'], 'refs/heads/main'))

    def test_branches_and_pull_requests_still_cancel_the_older_run(self):
        setting = self.concurrency['cancel-in-progress']
        # Names that look like main must not be taken for it.
        for ref in ('refs/heads/feature', 'refs/heads/main-old', 'refs/heads/x/main', 'refs/pull/12/merge',
                    'refs/tags/main'):
            with self.subTest(ref=ref):
                self.assertTrue(cancels(setting, ref))

    def test_runs_are_grouped_per_ref(self):
        # Without the ref in the group key, a push to a branch would take the waiting place of a run on main.
        self.assertIn('${{ github.ref }}', self.concurrency['group'])

    def test_no_job_brings_its_own_cancel_rule(self):
        settings = [line for line in self.text.splitlines()
                    if line.split('#', 1)[0].strip().startswith(('cancel-in-progress:', 'concurrency:'))]
        self.assertEqual(len(settings), 2, settings)

    def test_every_job_that_does_work_has_a_time_limit(self):
        # A stuck run on main is no longer ended by the next push, so each job must end by itself.
        jobs_text = self.text.split('\njobs:\n', 1)[1]
        parts = re.split(r'^  ([a-z0-9-]+):$', jobs_text, flags=re.M)
        jobs = dict(zip(parts[1::2], parts[2::2]))
        self.assertGreaterEqual(len(jobs), 10)
        without = sorted(name for name, body in jobs.items()
                         if not re.search(r'^    timeout-minutes: [1-9][0-9]*$', body, flags=re.M))
        # release-gate only reads the results of the other jobs in one short step.
        self.assertEqual(without, ['release-gate'])


class CiTriggerTests(unittest.TestCase):
    """What starts a run: a push to main, a pull request into main, or a person."""

    @classmethod
    def setUpClass(cls):
        """Cut the `on:` block out of the workflow, without comments and blank lines."""
        lines = WORKFLOW.read_text(encoding='utf-8').splitlines()
        start = lines.index('on:')
        rest = [line for line in lines[start + 1:] if line.strip() and not line.lstrip().startswith('#')]
        end = next(i for i, line in enumerate(rest) if not line.startswith(' '))
        cls.on = rest[:end]

    def test_only_main_is_tested_on_push(self):
        # Any other branch here would test every pull request commit twice (2026-12-22).
        self.assertEqual(self.on[self.on.index('  push:') + 1], '    branches: [main]')

    def test_pull_requests_into_main_and_a_start_by_hand_stay(self):
        # Without these two, a branch could not be tested before it reaches main (NIST SP 800-53 SA-11).
        self.assertEqual(self.on[self.on.index('  pull_request:') + 1], '    branches: [main]')
        self.assertIn('  workflow_dispatch:', self.on)

    def test_nothing_else_starts_a_run(self):
        # SECURITY: `pull_request_target` or `workflow_run` would run a stranger's code with this repository's
        # rights (CWE-829); neither may be added here without a person changing this test.
        events = [line.strip().rstrip(':') for line in self.on if line.startswith('  ') and not line.startswith('   ')]
        self.assertEqual(sorted(events), ['pull_request', 'push', 'workflow_dispatch'])


class CheckerTests(unittest.TestCase):
    """The checker must refuse what it is there to refuse."""

    def test_the_old_setting_is_recognised_as_cancelling_main(self):
        self.assertTrue(cancels('true', 'refs/heads/main'))

    def test_an_unknown_expression_is_refused(self):
        for setting in ('', 'True', "${{ github.ref == 'refs/heads/main' }}", '${{ always() }}',
                        "${{ github.ref != 'main' }}"):
            with self.subTest(setting=setting):
                with self.assertRaises(AssertionError):
                    cancels(setting, 'refs/heads/main')

    def test_a_missing_or_doubled_block_is_refused(self):
        with self.assertRaises(AssertionError):
            block('name: CI\n', 'concurrency')
        with self.assertRaises(AssertionError):
            block('concurrency:\n  group: a\nconcurrency:\n  group: b\n', 'concurrency')

    def test_comments_do_not_count_as_settings(self):
        text = 'concurrency:\n  # cancel-in-progress: true\n\n  group: a\n  cancel-in-progress: false\nenv:\n  X: y\n'
        self.assertEqual(block(text, 'concurrency'), {'group': 'a', 'cancel-in-progress': 'false'})


if __name__ == '__main__':
    unittest.main()
