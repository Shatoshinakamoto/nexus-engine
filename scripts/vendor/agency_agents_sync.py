#!/usr/bin/env python3
"""Keep NEXUS's pinned copy of the agency-agents roster in step with upstream (NTI-12).

Purpose
    agency-agents (https://github.com/msitarzewski/agency-agents, MIT) is a roster of specialist agent definitions:
    one Markdown file per agent (identity, mission, workflow, deliverables), grouped into divisions. NEXUS imports
    them as DATA (`nexus-catdb roles import`, crates/nexus-catdb/src/roles.rs): routed role categories and reference
    personas. This script keeps the pinned copy under third_party/agency-agents/:

        status   compare the pinned upstream commit with upstream HEAD (no files change)
        apply    replace third_party/agency-agents/ with a given upstream commit (default: HEAD of main), write the
                 pin + SHA-256 manifest, and print what changed
        verify   check that the vendored files still match the manifest (detects local edits)

    Only the agent files are vendored: `<division>/**/*.md` for the divisions listed in upstream's `divisions.json`,
    plus `divisions.json` and `LICENSE`. Upstream's installers, scripts, CI, README and integrations are NOT copied:
    NEXUS never runs upstream code, it only reads the Markdown as text.

Inputs
    Command line only. The upstream URL is a constant, never taken from input. `--ref` must match an allow-list
    pattern (commit hash, branch or tag name).
Outputs
    Files under third_party/agency-agents/ and third_party/agency-agents.UPSTREAM.json; a report on stdout.
    Exit codes: 0 ok / up to date, 1 behind upstream (status) or manifest mismatch (verify), 2 usage, environment
    or content error (nothing changed).

Security controls
    - Supply chain (NIST SP 800-161, SLSA source integrity): exact commit pin + per-file SHA-256 manifest; `verify`
      detects tampering; `apply` prints the full change list so a person reviews it before committing (the script
      never commits or pushes by itself).
    - Prompt-injection hygiene (OWASP LLM01): files carrying bidirectional-override or Unicode tag characters
      (invisible text a reviewer cannot see, CWE-1007-style deception) are refused, so the whole sync fails and
      nothing changes. The importer additionally flags suspicious instructions per profile.
    - CWE-22 / CWE-59: every archive member is checked: no absolute paths, no `..`, no links, no devices; files are
      written only below a fresh temporary staging folder, then moved into place.
    - CWE-78 / CWE-88: git runs as an argument vector, never through a shell, with `--` before the URL.
      GIT_TERMINAL_PROMPT=0: no credential prompts, no credentials sent.
    - CWE-400: archive size, file-count and per-file size caps (the per-file cap matches the importer's).
    - TLS verification is left on (git's default).

Dependencies
    Python 3.11+ standard library and `git`.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

UPSTREAM_URL = 'https://github.com/msitarzewski/agency-agents'   # SECURITY: constant, never from input
ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / 'third_party' / 'agency-agents'
META = ROOT / 'third_party' / 'agency-agents.UPSTREAM.json'
TOP_FILES = ('LICENSE', 'divisions.json')                        # copied as-is next to the division folders
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024                             # SECURITY: CWE-400 caps
MAX_FILES = 5000
MAX_FILE_BYTES = 256 * 1024                                       # same cap as roles::MAX_FILE_BYTES
MAX_DIVISIONS_BYTES = 1024 * 1024                                 # same cap as the importer's divisions.json read
# SECURITY: anchored allow-list for refs; `..` is refused separately (CWE-20, CWE-88 argument injection: no leading -).
REF_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$')
DIVISION_RE = re.compile(r'^[a-z0-9-]{1,96}$')                    # same shape as roles::valid_slug
# SECURITY: invisible-text characters refused in vendored prompts: bidi embeddings/overrides/isolates and the
# Unicode tag block (used to smuggle hidden instructions). ZWJ (U+200D) and variation selectors stay allowed
# because emoji in front matter use them.
# SECURITY: written as `re` escapes (ASCII only), so this source file itself carries no invisible characters.
HIDDEN_RE = re.compile(r'[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]')
ENV = dict(os.environ, GIT_TERMINAL_PROMPT='0')


def run(argv: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    """Run a command as an argument vector (no shell) and return the finished process with text output.

    Args:
        argv: program and arguments; never built from unvalidated input.
        cwd: working folder.
    Security: no shell (CWE-78); credential prompts disabled through ENV.
    """
    return subprocess.run(argv, cwd=cwd, env=ENV, check=False, text=True, capture_output=True)


def remote_head(ref: str = 'HEAD') -> str:
    """Return the full commit hash that `ref` names upstream, or '' if it cannot be resolved."""
    out = run(['git', 'ls-remote', '--', UPSTREAM_URL, ref])
    first = out.stdout.split()
    return first[0] if out.returncode == 0 and first and re.fullmatch(r'[0-9a-f]{40}', first[0]) else ''


def sha256_file(p: Path) -> str:
    """SHA-256 of one file, streamed in 1 MiB blocks."""
    h = hashlib.sha256()
    with p.open('rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def manifest_of(tree: Path) -> dict[str, str]:
    """Map every regular file below `tree` (POSIX relative path) to its SHA-256. Links are refused (CWE-59)."""
    out: dict[str, str] = {}
    for p in sorted(tree.rglob('*')):
        if p.is_symlink():
            raise ValueError(f'link found in vendored tree: {p.relative_to(tree)}')
        if p.is_file():
            out[p.relative_to(tree).as_posix()] = sha256_file(p)
    return out


def load_meta() -> dict:
    """Read the pin file; an empty dict when nothing is vendored yet."""
    return json.loads(META.read_text(encoding='utf-8')) if META.exists() else {}


def read_divisions(tar: tarfile.TarFile) -> set[str]:
    """Return the division folder names listed in the archive's `divisions.json`.

    Raises ValueError when the file is missing, too large, not the expected shape, or names an unsafe folder.
    Security: size cap (CWE-400); names must match DIVISION_RE so they can never be paths (CWE-22).
    """
    try:
        m = tar.getmember('divisions.json')
    except KeyError:
        raise ValueError('upstream has no divisions.json') from None
    if not m.isfile() or m.size > MAX_DIVISIONS_BYTES:
        raise ValueError('divisions.json is not a small regular file')
    src = tar.extractfile(m)
    assert src is not None
    data = json.loads(src.read().decode('utf-8'))
    names = data.get('divisions') if isinstance(data, dict) else None
    if not isinstance(names, dict) or not names:
        raise ValueError('divisions.json has no "divisions" object')
    bad = [n for n in names if not DIVISION_RE.match(n)]
    if bad:
        raise ValueError(f'unsafe division names: {bad[:5]}')
    return set(names)


def wanted(rel: str, divisions: set[str]) -> bool:
    """True when an archive path belongs in the vendored copy (allow-list, not deny-list)."""
    parts = rel.split('/')
    if len(parts) == 1:
        return rel in TOP_FILES
    # NTI-55: the runbooks, phase playbooks, coordination templates (strategy/) and worked examples (examples/) are
    # text the team templates read; only Markdown plus the one runbooks.json roster file, never scripts.
    if parts[0] == 'strategy':
        return (rel.endswith('.md') and len(parts) <= 3) or rel == 'strategy/runbooks.json'
    if parts[0] == 'examples':
        return rel.endswith('.md') and len(parts) == 2
    return parts[0] in divisions and rel.endswith('.md') and len(parts) <= 5


def safe_extract(archive: bytes, staging: Path) -> int:
    """Extract the allow-listed files of a `git archive` tar into `staging`.

    Returns the number of files written. Raises ValueError (and writes nothing further) on any unsafe member,
    over-cap file, or file carrying hidden bidi/tag characters.
    Security: CWE-22 (no absolute or `..` paths), CWE-59 (no links), CWE-400 (caps), OWASP LLM01 (hidden text).
    """
    count = 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:') as tar:
        divisions = read_divisions(tar)
        for m in tar.getmembers():
            name = m.name
            if m.type in (tarfile.XGLTYPE, tarfile.XHDTYPE) or name == 'pax_global_header':
                continue                                      # metadata records, not files
            parts = Path(name).parts
            if name.startswith('/') or '..' in parts or not parts:
                raise ValueError(f'unsafe path in archive: {name!r}')
            rel = Path(*parts).as_posix()
            if m.isdir() or not wanted(rel, divisions):
                continue
            if not m.isfile():
                raise ValueError(f'refused non-file archive member: {name!r}')   # links, devices, fifos
            if m.size > MAX_FILE_BYTES:
                raise ValueError(f'file over {MAX_FILE_BYTES} bytes: {rel}')
            count += 1
            if count > MAX_FILES:
                raise ValueError('archive has too many files')
            src = tar.extractfile(m)
            assert src is not None
            body = src.read()
            if rel.endswith('.md'):
                text = body.decode('utf-8')                   # not UTF-8 -> UnicodeDecodeError (a ValueError)
                if HIDDEN_RE.search(text):
                    raise ValueError(f'hidden bidi/tag characters in {rel}')
            target = staging / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(body)
            target.chmod(0o644)                               # data only: never executable
    return count


def cmd_status(_: argparse.Namespace) -> int:
    """Print the pin and upstream HEAD; exit 1 when upstream has moved on."""
    meta = load_meta()
    head = remote_head()
    if not head:
        print('could not reach upstream', file=sys.stderr)
        return 2
    pinned = meta.get('commit', '')
    print(f'pinned  {pinned or "(nothing vendored)"}')
    print(f'upstream HEAD {head}')
    return 0 if pinned == head else 1


def cmd_apply(args: argparse.Namespace) -> int:
    """Replace the vendored tree with an upstream commit and write the pin + manifest. Never commits."""
    ref = args.ref
    if not REF_RE.match(ref) or '..' in ref:
        print('bad --ref', file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix='aa-sync-') as tmp:
        clone = Path(tmp) / 'clone'
        # Blob-less clone keeps the download small; `--` ends options before the URL (CWE-88).
        r = run(['git', 'clone', '--quiet', '--filter=blob:none', '--no-checkout', '--', UPSTREAM_URL, str(clone)])
        if r.returncode != 0:
            print(f'clone failed: {r.stderr.strip()[:500]}', file=sys.stderr)
            return 2
        rev = run(['git', 'rev-parse', '--verify', '--end-of-options', f'{ref}^{{commit}}'], cwd=clone)
        commit = rev.stdout.strip()
        if rev.returncode != 0 or not re.fullmatch(r'[0-9a-f]{40}', commit):
            print(f'unknown ref {ref!r}', file=sys.stderr)
            return 2
        date = run(['git', 'show', '-s', '--format=%cI', commit], cwd=clone).stdout.strip()
        arc = subprocess.run(['git', 'archive', '--format=tar', commit], cwd=clone, env=ENV, check=False,
                             capture_output=True)
        if arc.returncode != 0 or len(arc.stdout) > MAX_ARCHIVE_BYTES:
            print('git archive failed or archive too large', file=sys.stderr)
            return 2
        staging = Path(tmp) / 'staging'
        staging.mkdir()
        try:
            files = safe_extract(arc.stdout, staging)
        except (ValueError, json.JSONDecodeError) as e:
            # SECURITY: fail closed; the existing vendored copy is untouched.
            print(f'refused, nothing changed: {e}', file=sys.stderr)
            return 2
        new_manifest = manifest_of(staging)
        old_manifest = load_meta().get('files', {})
        added = sorted(set(new_manifest) - set(old_manifest))
        removed = sorted(set(old_manifest) - set(new_manifest))
        changed = sorted(k for k in set(new_manifest) & set(old_manifest) if new_manifest[k] != old_manifest[k])
        # Move into place: old tree out first, so a failure never leaves a half-mixed tree.
        if DEST.exists():
            shutil.rmtree(DEST)
        shutil.copytree(staging, DEST)
    meta = {
        'upstream': UPSTREAM_URL,
        'commit': commit,
        'commit_date': date,
        'licence': 'MIT (LICENSE in the vendored tree)',
        'included': '<division>/**/*.md for divisions in divisions.json, strategy/**/*.md (2 levels) + '
                    'strategy/runbooks.json, examples/*.md, plus ' + ', '.join(TOP_FILES),
        'synced_at': datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z'),
        'files': new_manifest,
    }
    META.write_text(json.dumps(meta, indent=1, sort_keys=True) + '\n', encoding='utf-8')
    print(f'vendored {UPSTREAM_URL} @ {commit} ({date}): {files} files')
    print(f'added {len(added)}, removed {len(removed)}, changed {len(changed)}')
    for label, items in (('+', added), ('-', removed), ('~', changed)):
        for item in items[:400]:
            print(f'  {label} {item}')
    print('next: nexus-catdb --db roles.catdb roles import --from third_party/agency-agents '
          '(review flagged profiles), then review `git diff` and commit')
    return 0


def cmd_verify(_: argparse.Namespace) -> int:
    """Exit 1 if any vendored file differs from the manifest, or files were added or removed."""
    meta = load_meta()
    if not meta or not DEST.exists():
        print('nothing vendored', file=sys.stderr)
        return 2
    now = manifest_of(DEST)
    want = meta['files']
    bad = sorted(k for k in set(now) | set(want) if now.get(k) != want.get(k))
    crlf = 0
    for k in bad[:200]:
        hint = ''
        p = DEST / k
        # Same check as fast_anything_sync.py: a file that matches once CRLF becomes LF was converted by git
        # (core.autocrlf=true on Windows), not edited.
        if k in want and p.is_file() and not p.is_symlink():
            if hashlib.sha256(p.read_bytes().replace(b'\r\n', b'\n')).hexdigest() == want[k]:
                hint, crlf = ' (line endings only: CRLF from a Windows checkout)', crlf + 1
        print(f'  mismatch: {k}{hint}')
    print(f'{len(want)} files pinned at {meta["commit"][:12]}; {len(bad)} mismatched')
    if crlf:
        print(f'{crlf} file(s) differ only by CRLF line endings: .gitattributes keeps this tree byte for byte '
              '(-text); re-check it out: git rm -r -q --cached third_party/agency-agents && '
              'git checkout HEAD -- third_party/agency-agents', file=sys.stderr)
    return 1 if bad else 0


def main(argv: list[str]) -> int:
    """Parse the sub-command and run it."""
    ap = argparse.ArgumentParser(description='Maintain the pinned agency-agents roster.')
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('status', help='compare the pin with upstream HEAD').set_defaults(fn=cmd_status)
    a = sub.add_parser('apply', help='vendor an upstream commit (default HEAD of main)')
    a.add_argument('--ref', default='HEAD', help='commit, tag or branch (default HEAD)')
    a.set_defaults(fn=cmd_apply)
    sub.add_parser('verify', help='check vendored files against the manifest').set_defaults(fn=cmd_verify)
    ns = ap.parse_args(argv)
    return ns.fn(ns)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
