#!/usr/bin/env python3
"""NTI-0: check that every GitHub repository named in the native-tools plan exists.

Purpose
    The owner's tool list (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md, section 2) came from a video
    description and may hold wrong or invented links. This script asks GitHub's git endpoint for each
    repository's HEAD commit (``git ls-remote``). A repository that answers is real and public; one that
    asks for credentials does not exist (or is private) and is reported as MISSING.

Inputs
    One file argument: a text file with one ``owner/repo`` per line (``#`` comments and blank lines are
    skipped). Default: docs/research/data/nti-repo-list.txt.
Outputs
    CSV on stdout: ``status,repo,head`` (status OK or MISSING, head = first 12 hex chars of HEAD).
    A summary line on stderr. Exit code 0 when every repository answers, 1 when any is missing,
    2 on a bad input file.

Trust boundaries / security controls
    - The list is treated as untrusted text: each line must match a strict allow-list pattern
      (``^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$``) before it is used (CWE-20, OWASP ASVS V5.1).
    - git runs as an argument vector, never through a shell, so a line cannot inject commands (CWE-78).
    - ``GIT_TERMINAL_PROMPT=0`` stops git asking for a password for a missing repository; no credential
      is ever sent (CWE-522). TLS verification is left on.
    - Each call has a timeout, and the thread pool is bounded, so a slow host cannot hang the run (CWE-400).

Dependencies
    Python 3 standard library and the ``git`` command only; nothing to install.
"""
from __future__ import annotations

import concurrent.futures
import os
import re
import subprocess
import sys
from pathlib import Path

# SECURITY: allow-list for owner/repo names; anchored, no nested quantifiers (CWE-1333 ReDoS-safe).
REPO_RE = re.compile(r'^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$')
TIMEOUT_S = 30   # per repository; GitHub normally answers in under 2 s
WORKERS = 12     # bounded parallelism, polite to GitHub


def load(path: Path) -> list[str]:
    """Read and validate the repository list.

    Args:
        path: text file, one owner/repo per line.
    Returns:
        The validated names, in file order, without duplicates (case-insensitive).
    Raises:
        ValueError: a non-comment line is not a valid owner/repo name.
    Security: every line is checked against REPO_RE before it reaches git (CWE-20, CWE-78).
    """
    seen: set[str] = set()
    out: list[str] = []
    for n, raw in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if not REPO_RE.match(line) or '..' in line:
            raise ValueError(f'line {n}: not an owner/repo name')
        if line.lower() not in seen:
            seen.add(line.lower())
            out.append(line)
    return out


def head_of(repo: str) -> str:
    """Return the first 12 hex chars of the repository's HEAD, or '' when it does not answer.

    Args:
        repo: a name already validated by load().
    Security: argument vector (no shell), no credential prompt, bounded time.
    """
    env = dict(os.environ, GIT_TERMINAL_PROMPT='0')  # SECURITY: never prompt for or send credentials
    try:
        done = subprocess.run(
            ['git', 'ls-remote', f'https://github.com/{repo}', 'HEAD'],  # SECURITY: no shell (CWE-78)
            capture_output=True, text=True, timeout=TIMEOUT_S, env=env, check=False)
    except subprocess.TimeoutExpired:
        return ''
    first = done.stdout.split()
    return first[0][:12] if done.returncode == 0 and first else ''


def main(argv: list[str]) -> int:
    """Check every repository and print the CSV. See the module docstring for exit codes."""
    path = Path(argv[1]) if len(argv) > 1 else Path('docs/research/data/nti-repo-list.txt')
    try:
        repos = load(path)
    except (OSError, ValueError) as err:
        print(f'bad input: {err}', file=sys.stderr)
        return 2
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as pool:
        heads = list(pool.map(head_of, repos))
    missing = 0
    print('status,repo,head')
    for repo, head in sorted(zip(repos, heads), key=lambda p: p[0].lower()):
        missing += not head
        print(f"{'OK' if head else 'MISSING'},{repo},{head}")
    print(f'{len(repos) - missing} of {len(repos)} repositories answered; {missing} missing', file=sys.stderr)
    return 1 if missing else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
