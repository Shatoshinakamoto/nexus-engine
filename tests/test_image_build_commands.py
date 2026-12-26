"""
File: tests/test_image_build_commands.py
Purpose: Every command in this repository that builds one of its container images gives the build the second folder it
         needs, the nexus-database repository next to this one. Until 2026-12-22 only CI did; the Makefile, the release
         script, the two release pages and the note in the nexus-stuns file did not, so those builds could not work.
Inputs:  the tracked files listed in PLACES, `docker-compose.yml` and the two container files. All are files of this
         repository; nothing is built, started or downloaded.
Outputs: unittest results.
Security: without the option a build looks for an image called "nexus-database" in a public registry. A stranger could
         take that name and get their files into the image (dependency confusion, CWE-427; NIST SP 800-161 SR-3).
Dependencies: the Python standard library only (unittest).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The option as every place writes it: a folder on this computer, never an image name.
OPTION = '--build-context nexus-database=../nexus-database'

# Every tracked file with a build command for one of our images. A new file with such a command belongs in this list.
# The CI workflow is not here: its image job builds through Compose since 2026-12-26 and has its own test below.
PLACES = (
    'Makefile',
    'RELEASE_CHECKLIST.md',
    'deploy/nexus-stuns/Containerfile',
    'docs/RELEASE-VALIDATION.md',
    'docs/commands/nexus-stuns.md',
    'scripts/release-check.sh',
)

# A command, not a sentence about one: it stands at the start of the line, after a comment sign, a YAML key or the
# release script's own `run_gate NAME LOG` at most, and it names the image with -t.
BUILD_COMMAND = re.compile(r'^\s*(?:#\s*)?(?:Build:\s*|run:\s*|run_gate\s.*\s)?(?:docker|podman)\s+build\b.*\s-t\s')


def build_commands(text):
    """Return the build commands in `text`, each as one line.

    Parameters: text (str) - the whole file. Lines that end with a backslash are joined with the next line, without its
    comment sign, as the shell or a person who copies the command would read them.
    """
    joined = re.sub(r'\\\n\s*#?\s*', '', text)
    return [line.strip() for line in joined.splitlines() if BUILD_COMMAND.match(line)]


class ImageBuildCommands(unittest.TestCase):
    """The build commands of this repository."""

    def test_every_build_command_passes_the_folder_of_the_second_repository(self):
        for name in PLACES:
            with self.subTest(file=name):
                commands = build_commands((ROOT / name).read_text(encoding='utf-8'))
                # A file without a command means that the list above is old, not that all is well.
                self.assertTrue(commands, 'no build command found')
                for command in commands:
                    self.assertIn(OPTION, command)

    def test_docker_compose_passes_the_same_folder(self):
        # Compose has its own key for it, so the option text is not there.
        text = (ROOT / 'docker-compose.yml').read_text(encoding='utf-8')
        self.assertRegex(text, r'(?m)^ +additional_contexts:\n +nexus-database: \.\./nexus-database$')

    def test_ci_builds_the_image_through_compose(self):
        # Compose takes the folder from docker-compose.yml (test above). The job first compares what Compose worked out
        # with the folder it has just cloned, so a missing entry stops the job before anything is built.
        text = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        check = text.find('build.additional_contexts["nexus-database"]')
        build = text.find('docker compose build --pull nexus-proxy')
        self.assertGreater(check, 0, 'the check of the build folder is missing')
        self.assertGreater(build, check, 'the image must be built after the check of the build folder')
        # SECURITY: a plain build command that comes back to this file must pass the folder too (CWE-427).
        for command in build_commands(text):
            self.assertIn(OPTION, command)

    def test_both_container_files_really_need_it(self):
        # If they stop copying from that folder, the option and this whole test can go.
        for name in ('Dockerfile', 'deploy/nexus-stuns/Containerfile'):
            with self.subTest(file=name):
                self.assertIn('COPY --from=nexus-database ', (ROOT / name).read_text(encoding='utf-8'))

    def test_the_search_finds_commands_and_skips_sentences(self):
        self.assertEqual(build_commands('docker build -t a:b .\n'), ['docker build -t a:b .'])
        self.assertEqual(build_commands('        run: docker build --pull -t a:b .\n'), ['run: docker build --pull -t a:b .'])
        self.assertEqual(build_commands('# Build:   podman build -f x \\\n#              -t a:b .\n'),
                         ['# Build:   podman build -f x -t a:b .'])
        self.assertEqual(build_commands('  run_gate "docker build" "a.log" \\\n    docker build -t a:b . || G=1\n'),
                         ['run_gate "docker build" "a.log" docker build -t a:b . || G=1'])
        self.assertEqual(build_commands('We ran `docker build -t a:b .` once.\n| `docker build --pull` |\n'), [])


if __name__ == '__main__':
    unittest.main()
