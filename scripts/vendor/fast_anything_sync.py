#!/usr/bin/env python3
"""Keep NEXUS's vendored copy of fast-anything in step with the upstream project (NTI-19 / NTI-39).

Purpose
    fast-anything (https://github.com/EL4CTEO/fast-anything, MIT OR Apache-2.0) finds an app's hottest functions,
    has a coding agent port only those to Rust, proves the port returns the same results on real recorded calls,
    and swaps it in. The owner asked (2026-12-12) to include it natively and keep a constant fork of upstream main
    in NEXUS's own source tree. This script is that fork's maintenance tool:

        status   compare the pinned upstream commit with upstream HEAD (no files change)
        apply    replace third_party/fast-anything/ with a given upstream commit (default: HEAD of main),
                 write the pin + SHA-256 manifest, and print what changed
        verify   check that the vendored files still match the manifest (detects local edits)
        test     build and test the vendored copy (cargo build/test --locked, target dir outside the tree)

    The vendored tree is kept byte-identical to upstream (minus .github/, docs/assets/ and __pycache__/), with ONE
    kind of exception: security bumps of pinned dependencies in the fork's Cargo.lock (LOCK_PATCHES below), which
    `apply` re-applies after every sync while upstream still pins an affected version, and records in the pin file
    (`patches`, with the upstream and patched SHA-256). Source code is never patched: NEXUS integrates from outside
    (the `nexus fast` passthrough, docs, packaging), so every sync is a clean replace and upstream's licences travel
    with the code.

Inputs
    Command line only. The upstream URL is a constant, never taken from input. `--ref` must match an allow-list
    pattern (commit hash, branch or tag name).
Outputs
    Files under third_party/fast-anything/ and third_party/fast-anything.UPSTREAM.json; a report on stdout.
    Exit codes: 0 ok / up to date, 1 behind upstream (status) or manifest mismatch (verify) or failed tests (test),
    2 usage or environment error.

Security controls
    - Supply chain (NIST SP 800-161, SLSA source integrity): exact commit pin + per-file SHA-256 manifest; `verify`
      detects tampering; `apply` prints the full change list so a person reviews it before committing (the script
      never commits or pushes by itself).
    - CWE-22 / CWE-59: every archive member is checked: no absolute paths, no `..`, no links, no devices; files are
      written only below a fresh temporary staging folder, then moved into place.
    - CWE-78: git and cargo run as argument vectors, never through a shell. GIT_TERMINAL_PROMPT=0: no credential
      prompts, no credentials sent.
    - CWE-400: archive size and file-count caps.
    - TLS verification is left on (git's default).

Dependencies
    Python 3.11+ standard library (tomllib), `git`, and `cargo` (for `test`, and for `apply` when a lock patch is due).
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
import tomllib
from datetime import datetime, timezone
from pathlib import Path

UPSTREAM_URL = 'https://github.com/EL4CTEO/fast-anything'   # SECURITY: constant, never from input
ROOT = Path(__file__).resolve().parents[2]
DEST = ROOT / 'third_party' / 'fast-anything'
META = ROOT / 'third_party' / 'fast-anything.UPSTREAM.json'
EXCLUDE_PREFIXES = ('.github/', 'docs/assets/')               # CI config and images are not needed in NEXUS
# Compiled Python bytecode that upstream happens to commit: never vendor it (it is not reviewable source, and
# NEXUS's .gitignore drops it anyway, which would break `verify` on a fresh clone).
EXCLUDE_PARTS = frozenset({'__pycache__'})
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024                         # SECURITY: CWE-400 caps
MAX_FILES = 5000
# SECURITY: anchored allow-list for refs; `..` is refused separately (CWE-20, CWE-88 argument injection: no leading -).
REF_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$')
ENV = dict(os.environ, GIT_TERMINAL_PROMPT='0')
# Security bumps applied to the fork's Cargo.lock after each sync (NIST SP 800-161, SSDF RV.2 fix vulnerabilities).
# (crate, lowest safe version, advisories, date added). Only applied while upstream pins a LOWER version; `status`
# reports an entry as "no longer needed" once upstream catches up, and then it should be deleted here.
LOCK_PATCHES = (
    ('serde_json', '1.0.157', 'RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659', '2026-12-12'),
)
CRATE_RE = re.compile(r'^[a-z0-9_-]{1,64}$')
SEMVER_RE = re.compile(r'^\d{1,6}\.\d{1,6}\.\d{1,6}$')


def run(argv: list[str], cwd: Path | None = None, capture: bool = True, env: dict | None = None) -> subprocess.CompletedProcess:
    """Run a command as an argument vector (no shell) and return the finished process.

    Args:
        argv: program and arguments; never built from unvalidated input.
        cwd: working folder.
        capture: capture stdout/stderr as text when True.
        env: environment (default: ENV, which disables git credential prompts).
    Security: no shell (CWE-78).
    """
    return subprocess.run(argv, cwd=cwd, env=env or ENV, check=False, text=True,
                          capture_output=capture)


def remote_head(ref: str = 'HEAD') -> str:
    """Return the full commit hash that `ref` names upstream, or '' if it cannot be resolved."""
    out = run(['git', 'ls-remote', UPSTREAM_URL, ref])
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
    """Map every regular file below `tree` (POSIX relative path) to its SHA-256. Links are refused."""
    out: dict[str, str] = {}
    for p in sorted(tree.rglob('*')):
        if p.is_symlink():
            raise ValueError(f'link found in vendored tree: {p.relative_to(tree)}')   # SECURITY: CWE-59
        if p.is_file():
            out[p.relative_to(tree).as_posix()] = sha256_file(p)
    return out


def load_meta() -> dict:
    """Read the pin file; an empty dict when nothing is vendored yet."""
    return json.loads(META.read_text(encoding='utf-8')) if META.exists() else {}


def safe_extract(archive: bytes, staging: Path) -> int:
    """Extract a `git archive` tar into `staging`, refusing anything that is not a plain file or folder.

    Returns the number of files written.
    Security: CWE-22 (no absolute or `..` paths), CWE-59 (no links), CWE-400 (file-count cap); excluded prefixes
    are skipped.
    """
    count = 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode='r:') as tar:
        for m in tar.getmembers():
            name = m.name
            if m.type == tarfile.XGLTYPE or m.type == tarfile.XHDTYPE or name == 'pax_global_header':
                continue                                  # metadata records, not files
            parts = Path(name).parts
            if name.startswith('/') or '..' in parts or not parts:
                raise ValueError(f'unsafe path in archive: {name!r}')
            rel = Path(*parts).as_posix()
            if any(rel == p.rstrip('/') or rel.startswith(p) for p in EXCLUDE_PREFIXES) or EXCLUDE_PARTS & set(parts):
                continue
            target = staging / rel
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not m.isfile():
                raise ValueError(f'refused non-file archive member: {name!r}')   # links, devices, fifos
            count += 1
            if count > MAX_FILES:
                raise ValueError('archive has too many files')
            target.parent.mkdir(parents=True, exist_ok=True)
            src = tar.extractfile(m)
            assert src is not None
            target.write_bytes(src.read())
            # Keep the executable bit only; never copy owner, group or other mode bits from the archive.
            target.chmod(0o755 if m.mode & 0o111 else 0o644)
    return count


def cargo_version(tree: Path) -> str:
    """Read `version = "..."` from the [package] section of the vendored Cargo.toml (no TOML library needed)."""
    m = re.search(r'^\[package\][^\[]*?^version\s*=\s*"([^"]+)"', (tree / 'Cargo.toml').read_text(encoding='utf-8'),
                  re.M | re.S)
    return m.group(1) if m else 'unknown'


def semver_key(v: str) -> tuple[int, int, int, int]:
    """Sort key for a crate version: (major, minor, patch, 1) for a release, 0 in the last place for a pre-release
    (so 1.0.157-rc.1 sorts below 1.0.157)."""
    core, _, pre = v.partition('-')
    parts = (core.split('+')[0].split('.') + ['0', '0', '0'])[:3]
    nums = tuple(int(x) if x.isdigit() else 0 for x in parts)
    return (*nums, 0 if pre else 1)


def locked_versions(tree: Path, crate: str) -> list[str]:
    """All versions of `crate` from crates.io pinned in tree/Cargo.lock (parsed with tomllib, never executed)."""
    lock = tomllib.loads((tree / 'Cargo.lock').read_text(encoding='utf-8'))
    return [p['version'] for p in lock.get('package', [])
            if p.get('name') == crate and str(p.get('source', '')).startswith('registry+')]


def apply_lock_patches(tree: Path) -> list[dict]:
    """Bump each LOCK_PATCHES crate that `tree` pins below its safe version; return what was done.

    Runs `cargo update --manifest-path <tree>/Cargo.toml -p <crate>@<old> --precise <safe>` per affected version.
    Security: argument vector, no shell (CWE-78); crate and versions come from the constant table and are checked
    against allow-list patterns (CWE-20); cargo runs from a fresh empty folder so no `.cargo/config.toml` inside the
    downloaded tree can redirect the registry (CWE-15 external control of configuration); `cargo update` resolves
    only, it never runs build scripts; afterwards every file other than Cargo.lock must be unchanged, else the
    patch is refused (the bump may not touch sources).
    """
    done = []
    for crate, safe, advisories, added in LOCK_PATCHES:
        if not CRATE_RE.match(crate) or not SEMVER_RE.match(safe):
            raise ValueError(f'bad LOCK_PATCHES entry {crate!r}')
        for old in locked_versions(tree, crate):
            if semver_key(old) >= semver_key(safe):
                continue
            before = manifest_of(tree)
            with tempfile.TemporaryDirectory(prefix='fa-lockpatch-') as neutral:
                r = run(['cargo', 'update', '--manifest-path', str(tree / 'Cargo.toml'), '-p', f'{crate}@{old}',
                         '--precise', safe], cwd=Path(neutral))
            if r.returncode != 0:
                raise RuntimeError(f'cargo update {crate} {old} -> {safe} failed: {r.stderr.strip()[:400]}')
            after = manifest_of(tree)
            touched = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
            if touched != ['Cargo.lock']:
                raise RuntimeError(f'lock patch touched more than Cargo.lock: {touched[:5]}')
            done.append({'path': 'Cargo.lock', 'crate': crate, 'from': old, 'to': safe, 'advisories': advisories,
                         'added': added, 'upstream_sha256': before['Cargo.lock'], 'sha256': after['Cargo.lock']})
    return done


def cmd_status(_: argparse.Namespace) -> int:
    """Print the pinned commit and upstream HEAD; exit 1 when upstream has moved on."""
    meta = load_meta()
    head = remote_head()
    if not head:
        print('cannot reach upstream', file=sys.stderr)
        return 2
    pinned = meta.get('commit', '')
    print(f'pinned:   {pinned or "(nothing vendored)"} {meta.get("version", "")}')
    print(f'upstream: {head} (HEAD of {UPSTREAM_URL})')
    for p in meta.get('patches', []):
        print(f'patch:    {p["path"]}: {p["crate"]} {p["from"]} -> {p["to"]} ({p["advisories"]}; added {p["added"]})')
    applied = {p['crate'] for p in meta.get('patches', [])}
    for crate, safe, _adv, _added in LOCK_PATCHES:
        if crate not in applied:
            print(f'patch:    {crate} >= {safe}: no longer needed at this pin (delete it from LOCK_PATCHES once '
                  'upstream HEAD also pins a safe version)')
    if pinned == head:
        print('up to date')
        return 0
    print('behind upstream: run `python3 scripts/vendor/fast_anything_sync.py apply` then `test`, review, commit')
    return 1


def cmd_apply(args: argparse.Namespace) -> int:
    """Replace the vendored tree with an upstream commit and write the pin + manifest. Never commits."""
    ref = args.ref
    if not REF_RE.match(ref) or '..' in ref:
        print('bad --ref', file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory(prefix='fa-sync-') as tmp:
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
        files = safe_extract(arc.stdout, staging)
        # SECURITY: security bumps of the fork's lockfile, recorded with both hashes (NIST SP 800-161).
        try:
            patches = apply_lock_patches(staging)
        except (RuntimeError, ValueError) as e:
            print(f'lock patch failed, nothing changed: {e}', file=sys.stderr)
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
        version = cargo_version(DEST)
    meta = {
        'upstream': UPSTREAM_URL,
        'commit': commit,
        'commit_date': date,
        'version': version,
        'licence': 'MIT OR Apache-2.0 (LICENSE-MIT, LICENSE-APACHE in the vendored tree)',
        'excluded': list(EXCLUDE_PREFIXES) + sorted(p + '/' for p in EXCLUDE_PARTS),
        'synced_at': datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z'),
        'files': new_manifest,
        'patches': patches,
    }
    META.write_text(json.dumps(meta, indent=1, sort_keys=True) + '\n', encoding='utf-8')
    print(f'vendored {UPSTREAM_URL} @ {commit} ({version}, {date}): {files} files')
    print(f'added {len(added)}, removed {len(removed)}, changed {len(changed)}')
    for p in patches:
        print(f'  patched {p["path"]}: {p["crate"]} {p["from"]} -> {p["to"]} ({p["advisories"]})')
    for label, items in (('+', added), ('-', removed), ('~', changed)):
        for item in items[:200]:
            print(f'  {label} {item}')
    print('next: python3 scripts/vendor/fast_anything_sync.py test   (then review `git diff` and commit)')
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
        # A file that matches once CRLF is turned back into LF was changed by git's line-ending conversion
        # (core.autocrlf=true on Windows), not by a person: say so, so nobody "fixes" it by re-pinning.
        if k in want and p.is_file() and not p.is_symlink():
            if hashlib.sha256(p.read_bytes().replace(b'\r\n', b'\n')).hexdigest() == want[k]:
                hint, crlf = ' (line endings only: CRLF from a Windows checkout)', crlf + 1
        print(f'  mismatch: {k}{hint}')
    print(f'{len(want)} files pinned at {meta["commit"][:12]}; {len(bad)} mismatched')
    if crlf:
        print(f'{crlf} file(s) differ only by CRLF line endings: .gitattributes keeps this tree byte for byte '
              '(-text); re-check it out: git rm -r -q --cached third_party/fast-anything && '
              'git checkout HEAD -- third_party/fast-anything', file=sys.stderr)
    return 1 if bad else 0


def cmd_test(_: argparse.Namespace) -> int:
    """Build and test the vendored copy with its own lockfile; target dir stays outside the vendored tree."""
    env = dict(ENV, CARGO_TARGET_DIR=str(ROOT / 'target' / 'fast-anything'), CARGO_INCREMENTAL='0',
               CARGO_PROFILE_DEV_DEBUG='0', CARGO_PROFILE_TEST_DEBUG='0')
    for argv in (['cargo', 'build', '--locked'], ['cargo', 'test', '--locked', '--no-fail-fast']):
        print('$ ' + ' '.join(argv), flush=True)
        r = subprocess.run(argv, cwd=DEST, env=env, check=False)
        if r.returncode != 0:
            print(f'{argv[1]} failed (exit {r.returncode})')
            return 1
    return 0


def main(argv: list[str]) -> int:
    """Parse the sub-command and run it."""
    ap = argparse.ArgumentParser(description='Maintain the vendored fast-anything fork.')
    sub = ap.add_subparsers(dest='cmd', required=True)
    sub.add_parser('status', help='compare the pin with upstream HEAD').set_defaults(fn=cmd_status)
    a = sub.add_parser('apply', help='vendor an upstream commit (default HEAD of main)')
    a.add_argument('--ref', default='HEAD', help='commit, tag or branch (default HEAD)')
    a.set_defaults(fn=cmd_apply)
    sub.add_parser('verify', help='check vendored files against the manifest').set_defaults(fn=cmd_verify)
    sub.add_parser('test', help='cargo build + test the vendored copy').set_defaults(fn=cmd_test)
    ns = ap.parse_args(argv)
    return ns.fn(ns)


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
