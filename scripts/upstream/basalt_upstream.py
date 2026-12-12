#!/usr/bin/env python3
"""Track the Basalt inference engine upstream for the BSL optimization plan.

Purpose
    NEXUS plans to take speed techniques from Basalt (https://github.com/jesdga95/basalt, MIT), see
    docs/roadmap/BASALT-OPTIMIZATIONS-PLAN.md. The owner asked (2026-12-12) to keep checking upstream main for new
    improvements later. This tool compares the pinned commit in third_party/basalt.UPSTREAM.json with upstream main:

        status   list the upstream commits since the pin that touched each BSL item's watched paths, the new release
                 notes, and whether LICENSE / THIRD_PARTY_LICENSES changed. Changes no files.
        pin      move the pin to a reviewed commit (default: upstream main), after checking that the licence files
                 still match the recorded hashes.

    It never copies upstream code into NEXUS, never commits and never pushes. Porting is a reviewed, manual step
    recorded in the pin file's `taken` list.

Inputs (trust boundaries)
    Command line only. The upstream URL is a constant, never taken from input. `--commit` must be a 40-hex commit id
    (allow-list, CWE-20). Upstream content (commit subjects, file names) is untrusted text: it is printed with control
    characters removed (CWE-117 log/terminal injection) and never executed.
Outputs
    A report on stdout (text or `--json`); `pin` rewrites third_party/basalt.UPSTREAM.json.
    Exit codes: 0 up to date / pinned, 1 upstream has new commits (status), 2 usage or environment error,
    3 a licence file changed (review before taking anything).

Security controls
    - Supply chain (NIST SP 800-161, SLSA source integrity): exact commit pin; licence file SHA-256 checked on every
      run so a licence change is never missed (SA-4, CM-3 change review by a person).
    - CWE-78: git runs as an argument vector, never through a shell. GIT_TERMINAL_PROMPT=0 and an empty credential
      helper: no prompts, no credentials sent. TLS verification stays on (git's default, SC-8).
    - CWE-377: clones go to a fresh mkdtemp folder that is removed afterwards.
    - CWE-400: git calls have a time limit; output lists are capped.

Dependencies
    Python 3.10+ standard library and `git` 2.20+ (partial clone with --filter=blob:none).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

# SECURITY: constant upstream URL (CWE-918/CWE-20): the tool can only ever talk to this repository.
UPSTREAM_URL = "https://github.com/jesdga95/basalt.git"
ROOT = Path(__file__).resolve().parents[2]
PIN_FILE = ROOT / "third_party" / "basalt.UPSTREAM.json"
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
GIT_TIMEOUT_S = 600
MAX_LINES_PER_ITEM = 50  # SECURITY: bounded report size (CWE-400)
# SECURITY: no prompts and no stored credentials are used for this public, read-only clone.
ENV = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "", "LC_ALL": "C"}


def clean(text: str) -> str:
    """Remove control characters from untrusted upstream text before printing it.

    Security: stops terminal escape / log injection from commit subjects or file names (CWE-117, CWE-150).
    """
    return "".join(ch for ch in text if ch == "\t" or (ord(ch) >= 32 and ord(ch) != 127))


def git(args: list[str], cwd: Path | None = None, binary: bool = False) -> subprocess.CompletedProcess:
    """Run git with an argument vector (no shell, CWE-78) and a time limit (CWE-400).

    Args:
        args: git arguments after the empty credential helper option.
        cwd: working folder, or None.
        binary: return stdout as bytes (for file contents) instead of text.
    Returns:
        The finished process; the caller checks returncode.
    """
    argv = ["git", "-c", "credential.helper=", *args]
    return subprocess.run(argv, cwd=cwd, env=ENV, capture_output=True, text=not binary,
                          timeout=GIT_TIMEOUT_S, check=False)


def load_pin(path: Path = PIN_FILE) -> dict:
    """Read and minimally validate the pin record (fails closed on a malformed file, CWE-20)."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not COMMIT_RE.match(str(data.get("commit", ""))):
        raise ValueError("pin file: commit is not a 40-hex id")
    if not isinstance(data.get("watch"), dict) or not isinstance(data.get("licence_files"), dict):
        raise ValueError("pin file: watch / licence_files missing")
    return data


def clone(url: str, dest: Path, branch: str) -> None:
    """Blobless clone of one branch (history only; file bodies are fetched on demand)."""
    r = git(["clone", "--quiet", "--filter=blob:none", "--no-checkout", "--single-branch",
             "--branch", branch, url, str(dest)])
    if r.returncode != 0:
        raise RuntimeError("git clone failed: " + clean(r.stderr.strip())[:400])


def file_sha256(repo: Path, commit: str, name: str) -> str | None:
    """SHA-256 of `name` at `commit`, or None when the file does not exist there."""
    r = git(["show", f"{commit}:{name}"], cwd=repo, binary=True)
    return hashlib.sha256(r.stdout).hexdigest() if r.returncode == 0 else None


def report(pin: dict, repo: Path, head: str) -> dict:
    """Compare the pinned commit with `head` in a cloned repository.

    Returns a dict with head, head_date, behind (commit count), per-item commit lines, new release-note files and
    licence changes. Raises RuntimeError when the pinned commit is not in upstream history (force-push or rewrite):
    that needs a person to look, so it is reported as an error, never skipped.
    """
    base = pin["commit"]
    if git(["cat-file", "-e", f"{base}^{{commit}}"], cwd=repo).returncode != 0:
        raise RuntimeError("pinned commit is no longer in upstream history; review upstream by hand")
    date = git(["show", "-s", "--format=%cI", head], cwd=repo).stdout.strip()
    count = git(["rev-list", "--count", f"{base}..{head}"], cwd=repo).stdout.strip()
    items: dict[str, list[str]] = {}
    for item, paths in sorted(pin["watch"].items(), key=lambda kv: int(kv[0].split("-")[1])):
        r = git(["log", "--format=%h %cs %s", f"{base}..{head}", "--", *paths], cwd=repo)
        lines = [clean(x) for x in r.stdout.splitlines() if x.strip()]
        if lines:
            items[item] = lines[:MAX_LINES_PER_ITEM] + ([f"... {len(lines) - MAX_LINES_PER_ITEM} more"]
                                                       if len(lines) > MAX_LINES_PER_ITEM else [])
    notes_dir = pin.get("release_notes", "docs/changelog/")
    r = git(["diff", "--name-only", "--diff-filter=AM", base, head, "--", notes_dir], cwd=repo)
    notes = [clean(x) for x in r.stdout.splitlines() if x.strip()][:MAX_LINES_PER_ITEM]
    licence_changes = []
    for name, want in pin["licence_files"].items():
        got = file_sha256(repo, head, name)
        if got != want:
            # SECURITY: a licence change blocks taking anything until a person reviews it (SA-4).
            licence_changes.append({"file": name, "pinned": want, "upstream": got})
    return {"pinned": base, "head": head, "head_date": date, "behind": int(count or 0),
            "items": items, "release_notes": notes, "licence_changes": licence_changes}


def print_text(rep: dict) -> None:
    """Print a report for a person."""
    print(f"pinned  {rep['pinned']}")
    print(f"upstream {rep['head']} ({rep['head_date']}), {rep['behind']} commits ahead of the pin")
    if not rep["behind"]:
        print("up to date")
    for item, lines in rep["items"].items():
        print(f"\n{item}: {len(lines)} commit(s) touched its watched paths")
        for line in lines:
            print("  " + line)
    if rep["release_notes"]:
        print("\nrelease notes added or changed: " + ", ".join(rep["release_notes"]))
    for ch in rep["licence_changes"]:
        print(f"\nLICENCE CHANGED: {ch['file']} pinned {ch['pinned']} upstream {ch['upstream']}")


def cmd_status(args: argparse.Namespace, url: str = UPSTREAM_URL, pin_path: Path = PIN_FILE) -> int:
    """`status`: report what changed upstream since the pin. Changes no files."""
    pin = load_pin(pin_path)
    tmp = Path(tempfile.mkdtemp(prefix="basalt-upstream-"))  # SECURITY: private temp folder (CWE-377)
    try:
        clone(url, tmp / "repo", pin.get("branch", "main"))
        repo = tmp / "repo"
        head = git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()
        rep = report(pin, repo, head)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if args.json:
        print(json.dumps(rep, indent=1))
    else:
        print_text(rep)
    if rep["licence_changes"]:
        return 3
    return 1 if rep["behind"] else 0


def cmd_pin(args: argparse.Namespace, url: str = UPSTREAM_URL, pin_path: Path = PIN_FILE) -> int:
    """`pin`: move the pin to a reviewed commit after checking the licence files are unchanged."""
    if args.commit and not COMMIT_RE.match(args.commit):
        print("--commit must be a full 40-character lowercase hex commit id", file=sys.stderr)
        return 2
    pin = load_pin(pin_path)
    tmp = Path(tempfile.mkdtemp(prefix="basalt-upstream-"))
    try:
        clone(url, tmp / "repo", pin.get("branch", "main"))
        repo = tmp / "repo"
        target = args.commit or git(["rev-parse", "HEAD"], cwd=repo).stdout.strip()
        if git(["cat-file", "-e", f"{target}^{{commit}}"], cwd=repo).returncode != 0:
            print("commit not found on upstream main", file=sys.stderr)
            return 2
        changed = [n for n, want in pin["licence_files"].items() if file_sha256(repo, target, n) != want]
        if changed:
            print("licence file(s) changed: " + ", ".join(changed) + "; review them, update CREDITS.md / NOTICE "
                  "and licence_files by hand first", file=sys.stderr)
            return 3
        date = git(["show", "-s", "--format=%cI", target], cwd=repo).stdout.strip()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    pin["commit"] = target
    pin["commit_date"] = date
    pin["checked_on"] = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    pin_path.write_text(json.dumps(pin, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"pinned {target} ({date})")
    return 0


def main(argv: list[str]) -> int:
    """Parse arguments and run a subcommand; environment failures exit 2 without a stack trace (fail closed)."""
    ap = argparse.ArgumentParser(description="Track the Basalt upstream for docs/roadmap/BASALT-OPTIMIZATIONS-PLAN.md")
    sub = ap.add_subparsers(dest="cmd", required=True)
    st = sub.add_parser("status", help="report upstream changes since the pin (no files change)")
    st.add_argument("--json", action="store_true", help="print the report as JSON")
    pn = sub.add_parser("pin", help="move the pin to a reviewed commit (default: upstream main)")
    pn.add_argument("--commit", help="40-hex commit id on upstream main")
    args = ap.parse_args(argv)
    try:
        return cmd_status(args) if args.cmd == "status" else cmd_pin(args)
    except (RuntimeError, ValueError, OSError, subprocess.TimeoutExpired) as e:
        # SECURITY: short message only, no stack trace (fail securely).
        print(f"error: {clean(str(e))[:400]}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
