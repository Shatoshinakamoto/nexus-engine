"""Checks the glibc gate of the release files (`scripts/check_glibc.py`) and that both release workflows use it.

Purpose: a program built on a new Linux does not start on an older one. The gate must name such a file, and it must
never say "good" about something that it could not read (NIST SP 800-218 PS.3, CWE-636).

Input: small files made here with the ELF mark, a stand-in for `readelf` that prints prepared answers, the machine's
own `/bin/sh`, and the two workflow files, read as text. No network, nothing from a release is started.
Output: unittest results. Run: `python3 -m unittest tests.test_check_glibc` from the repository root.

Dependencies: standard library only; the test with a real program is skipped where `readelf` is missing (Windows, macOS).
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/check_glibc.py'
WORKFLOWS = ROOT / '.github/workflows'

# What readelf 2.42 prints for the needs of a program (shortened).
ANSWER = """Version needs section '.gnu.version_r' contains 1 entry:
  0x0020: Version: 1  File: libc.so.6  Cnt: 4
  0x00a0:   Name: GLIBC_2.2.5  Flags: none  Version: 3
  0x0090:   Name: GLIBC_2.9  Flags: none  Version: 19
  0x0210:   Name: GLIBC_%s  Flags: none  Version: 2
  0x0230:   Name: GLIBC_2.99  Flags: WEAK  Version: 24
"""


@unittest.skipIf(os.name == 'nt', 'the stand-in for readelf is a shell script')
class GlibcGate(unittest.TestCase):
    """Runs the script as the workflows do, with a `readelf` whose answer the test chooses."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='check-glibc-'))
        self.addCleanup(shutil.rmtree, self.dir)
        (self.dir / 'bin').mkdir()
        self.elf = self.dir / 'program'
        self.elf.write_bytes(b'\x7fELF and more')

    def run_gate(self, *args, answer=ANSWER % '2.39', error='', code=0):
        """Run the gate; `readelf` prints `answer` and `error` and ends with `code`. Returns (exit code, all text)."""
        (self.dir / 'answer').write_text(answer)
        (self.dir / 'error').write_text(error)
        fake = self.dir / 'bin/readelf'
        fake.write_text('#!/bin/sh\ncat "%s/answer"\ncat "%s/error" >&2\nexit %d\n' % (self.dir, self.dir, code))
        fake.chmod(0o700)
        done = subprocess.run([sys.executable, '-I', str(SCRIPT), *map(str, args)], capture_output=True, text=True,
                              env=dict(os.environ, PATH='%s%s%s' % (self.dir / 'bin', os.pathsep, os.environ['PATH'])))
        return done.returncode, done.stdout + done.stderr

    def test_the_promised_version_is_good_and_a_newer_one_is_not(self):
        # 2.9 is older than 2.39 and 2.43 newer: the parts are compared as numbers. 2.99 is WEAK, so it does not count.
        self.assertEqual(self.run_gate(self.elf)[0], 0)
        code, text = self.run_gate(self.elf, answer=ANSWER % '2.43')
        self.assertEqual(code, 1, text)
        self.assertIn('TOO NEW %s: needs glibc 2.43' % self.elf, text)
        self.assertEqual(self.run_gate('--max', '2.43', self.elf, answer=ANSWER % '2.43')[0], 0)
        self.assertEqual(self.run_gate('--max', '2.38', self.elf)[0], 1)

    def test_every_elf_file_of_a_folder_is_read_and_nothing_else(self):
        inner = self.dir / 'release/bin'
        inner.mkdir(parents=True)
        shutil.copy(self.elf, inner / 'one')
        shutil.copy(self.elf, inner / '--help')  # a name that looks like an option of readelf
        (inner / 'README.md').write_text('GLIBC_9.99')
        (inner / 'link').symlink_to(self.elf)
        code, text = self.run_gate(self.dir / 'release')
        self.assertEqual(code, 0, text)
        self.assertIn('0 of 2 files', text)

    def test_a_static_program_needs_nothing(self):
        code, text = self.run_gate(self.elf, answer='\nNo version information found in this file.\n')
        self.assertEqual(code, 0, text)
        self.assertIn('needs no glibc', text)

    def test_not_found_out_is_never_good(self):
        plain = self.dir / 'plain'
        plain.write_text('text')
        for name, args, more in (
                ('no such file', [self.dir / 'gone'], {}),
                ('one of two is missing', [self.elf, self.dir / 'gone'], {}),
                ('no ELF file', [plain], {}),
                ('an empty folder', [self.dir / 'bin'], {}),
                ('readelf fails', [self.elf], {'code': 1}),
                ('readelf warns', [self.elf], {'error': 'readelf: Warning: damaged'}),
                ('an answer in another form', [self.elf], {'answer': 'File: libc.so.6 GLIBC 2.43\n'}),
                ('a limit that is no version', ['--max', 'new', self.elf], {}),
        ):
            with self.subTest(name):
                code, text = self.run_gate(*args, **more)
                self.assertEqual(code, 2, text)

    @unittest.skipUnless(shutil.which('readelf'), 'needs readelf (binutils)')
    def test_a_real_program(self):
        if not Path('/bin/sh').read_bytes().startswith(b'\x7fELF'):
            self.skipTest('/bin/sh is not an ELF file here')
        for limit, wanted in (('99.0', 0), ('2.0', 1)):
            done = subprocess.run([sys.executable, '-I', str(SCRIPT), '--max', limit, '/bin/sh'], capture_output=True, text=True)
            self.assertEqual(done.returncode, wanted, done.stdout + done.stderr)


class Workflows(unittest.TestCase):
    """The files people download come from a fixed runner image and pass the gate before they are uploaded."""

    def test_linux_release_files_are_built_on_a_fixed_image_and_checked(self):
        for name in ('release.yml', 'claude-desktop.yml'):
            text = (WORKFLOWS / name).read_text(encoding='utf-8')
            code = '\n'.join(line.split(' #')[0] for line in text.splitlines() if not line.lstrip().startswith('#'))
            with self.subTest(name):
                self.assertNotRegex(code, r'(runs-on|os): *ubuntu-latest')
                self.assertIn('ubuntu-24.04', code)
                self.assertLess(0, code.find('scripts/check_glibc.py'))
                self.assertLess(code.find('scripts/check_glibc.py'), code.find('actions/upload-artifact'))


if __name__ == '__main__':
    unittest.main()
