#!/usr/bin/env python3
"""Track the ARTEX upstream for the isolated AGPL-3.0 integration boundary.

Purpose
    ARTEX (https://github.com/jiwoochris/artex-global, AGPL-3.0; canonical Autumn-27/ARTEX now inaccessible) is an
    autonomous LLM-multi-agent penetration-testing system. NEXUS Engine integrates it ONLY arm's-length: a
    developer-run ARTEX reached over its HTTP API (crates/nexus-proxy/src/artex.rs). No ARTEX source is vendored,
    linked or compiled into NEXUS, so NEXUS keeps its Apache-2.0 OR MIT licence (an AGPL-3.0 derivative would
    relicense whatever links it). This tool keeps the pin honest; it never copies ARTEX code into NEXUS.

        status   Compare the pinned commit in third_party/artex.UPSTREAM.json with upstream main: list new commits
                 since the pin and report whether the LICENSE file still matches the recorded SHA-256. Changes no
                 files.
        pin      Move the pin to a reviewed commit (default: upstream main) AFTER checking the licence hash still
                 matches, so a silent licence change can never slip through a re-pin.

    Porting is forbidden by policy: there is no "take" step. The autonomous offensive engine is deliberately NOT
    reimplemented in-tree (docs/features/artex-isolated-agpl.md). NEXUS's own gates (dry-run default, human approval
    on every offensive action, no bundled exploits/payloads/evasion/mass-targeting) live in mcp_nx and are unchanged.

Inputs (trust boundaries)
    Command line only. The upstream URL is a constant, never taken from input (CWE-918/CWE-20 SSRF/injection).
    `--commit` must be a 40-hex commit id (allow-list). Upstream content (commit subjects, file names) is untrusted
    text: printed with control characters stripped (CWE-117 terminal/log injection) and never executed.
Outputs
    A report on stdout (text or `--json`); `pin` rewrites third_party/artex.UPSTREAM.json.
    Exit codes: 0 up to date / pinned, 1 upstream has new commits (status), 2 usage or environment error,
    3 the LICENSE file changed upstream (a human must review before moving the pin).

Security controls
    - Supply chain (NIST SP 800-161, SLSA source integrity; SA-4, CM-3): exact commit pin; LICENSE SHA-256 checked on
      every run so a licence change is never missed and is reviewed by a person (CWE-494 download integrity).
    - CWE-78 OS command injection: git is run as an argument vector, never through a shell; GIT_TERMINAL_PROMPT=0 and
      an empty askpass/credential helper mean no prompts and no credentials leave the host. TLS verification stays on
      (git default, NIST SC-8).
    - CWE-377 insecure temp file: clones go to a fresh mkdtemp directory removed in a finally block.
    - CWE-400 resource exhaustion: every git call has a timeout; printed lists are capped.

Dependencies
    Python 3.10+ standard library and git 2.20+ (partial clone with --filter=blob:none). Chosen because the repo's
    other upstream trackers (scripts/upstream/basalt_upstream.py) already rely only on these; no third-party packages.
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

# SECURITY: constant upstream URL (CWE-918/CWE-20) — the tool can only ever talk to this one repository.
UPSTREAM_URL = "https://github.com/jiwoochris/artex-global.git"
ROOT = Path(__file__).resolve().parents[2]
PIN_FILE = ROOT / "third_party" / "artex.UPSTREAM.json"
LICENSE_PATH_IN_REPO = "LICENSE"  # path of the licence file inside the ARTEX tree
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
GIT_TIMEOUT_S = 600
MAX_COMMITS_LISTED = 50  # SECURITY: bounded report size (CWE-400)
# SECURITY: no prompts and no stored credentials for this public, read-only clone (CWE-522).
ENV = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "", "LC_ALL": "C"}


def _sanitize(text: str) -> str:
    """Strip control characters from untrusted upstream text before printing (CWE-117)."""
    return "".join(ch for ch in text if ch == "\n" or (32 <= ord(ch) < 127) or ord(ch) >= 160)


def _git(args: list[str], cwd: Path | None = None) -> str:
    """Run git as an argument vector (never a shell) with a timeout; return stdout.

    Security: no shell (CWE-78), bounded time (CWE-400), credentials/prompts disabled (CWE-522).
    """
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        env=ENV,
        capture_output=True,
        text=True,
        timeout=GIT_TIMEOUT_S,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {_sanitize(proc.stderr.strip())[:300]}")
    return proc.stdout


def _load_pin() -> dict:
    with PIN_FILE.open(encoding="utf-8") as fh:
        return json.load(fh)


def _clone_blobless(dest: Path) -> None:
    """Partial clone (no blobs) of upstream main into dest; blobs fetched on demand."""
    _git(["clone", "--filter=blob:none", "--no-checkout", "--quiet", UPSTREAM_URL, str(dest)])


def _license_sha256(repo: Path, commit: str) -> str | None:
    """Return the SHA-256 of the LICENSE file at `commit`, or None if the path is absent."""
    try:
        blob = subprocess.run(
            ["git", "show", f"{commit}:{LICENSE_PATH_IN_REPO}"],
            cwd=str(repo), env=ENV, capture_output=True, timeout=GIT_TIMEOUT_S, check=True,
        ).stdout
    except subprocess.CalledProcessError:
        return None
    return hashlib.sha256(blob).hexdigest()


def _commits_since(repo: Path, pinned: str, head: str) -> list[str]:
    if pinned == head:
        return []
    out = _git(["log", "--no-merges", "--format=%h %ci %s", f"{pinned}..{head}"], cwd=repo)
    return [ln for ln in out.splitlines() if ln.strip()][:MAX_COMMITS_LISTED]


def cmd_status(as_json: bool) -> int:
    pin = _load_pin()
    pinned = pin["commit"]
    recorded_lic = pin.get("licence_files", {}).get("LICENSE", "")
    tmp = Path(tempfile.mkdtemp(prefix="artex-upstream-"))
    try:
        _clone_blobless(tmp)
        head = _git(["rev-parse", "origin/main"], cwd=tmp).strip()
        live_lic = _license_sha256(tmp, "origin/main")
        new_commits = _commits_since(tmp, pinned, head)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)  # SECURITY: CWE-377 cleanup

    licence_changed = live_lic is not None and recorded_lic != "" and live_lic != recorded_lic
    report = {
        "upstream": UPSTREAM_URL,
        "pinned_commit": pinned,
        "upstream_head": head,
        "up_to_date": head == pinned,
        "new_commit_count": len(new_commits),
        "new_commits": [_sanitize(c) for c in new_commits],
        "licence_recorded_sha256": recorded_lic,
        "licence_upstream_sha256": live_lic,
        "licence_changed": licence_changed,
    }
    if as_json:
        print(json.dumps(report, indent=1))
    else:
        print(f"ARTEX upstream: {UPSTREAM_URL}")
        print(f"  pinned : {pinned}")
        print(f"  head   : {head}")
        if licence_changed:
            print("  LICENSE CHANGED upstream — review before moving the pin (AGPL terms may have changed).")
        elif live_lic == recorded_lic:
            print("  LICENSE unchanged (SHA-256 matches the pin).")
        if head == pinned:
            print("  up to date.")
        else:
            print(f"  {len(new_commits)} new commit(s) since the pin:")
            for c in new_commits:
                print(f"    {_sanitize(c)}")
        print("  Note: ARTEX is isolated (AGPL-3.0, arm's-length). This tool never copies ARTEX code into NEXUS.")
    if licence_changed:
        return 3
    return 0 if head == pinned else 1


def cmd_pin(commit: str | None, as_json: bool) -> int:
    pin = _load_pin()
    recorded_lic = pin.get("licence_files", {}).get("LICENSE", "")
    tmp = Path(tempfile.mkdtemp(prefix="artex-upstream-"))
    try:
        _clone_blobless(tmp)
        target = commit or _git(["rev-parse", "origin/main"], cwd=tmp).strip()
        if not COMMIT_RE.match(target):  # SECURITY: allow-list the commit id (CWE-20)
            print(f"error: --commit must be a 40-hex commit id, got {target!r}", file=sys.stderr)
            return 2
        live_lic = _license_sha256(tmp, target)
        if live_lic is None:
            print("error: LICENSE not found at the target commit", file=sys.stderr)
            return 2
        if recorded_lic and live_lic != recorded_lic:
            # SECURITY: never move the pin silently across a licence change (CM-3 human review).
            print("error: LICENSE changed between the pinned and target commit — review the AGPL terms first;",
                  "refusing to move the pin automatically.", file=sys.stderr)
            return 3
        date = _git(["show", "-s", "--format=%cs", target], cwd=tmp).strip()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    pin["commit"] = target
    pin["commit_date"] = date
    pin["checked_on"] = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    pin.setdefault("licence_files", {})["LICENSE"] = live_lic
    PIN_FILE.write_text(json.dumps(pin, indent=1) + "\n", encoding="utf-8")
    msg = {"pinned_commit": target, "commit_date": date, "licence_sha256": live_lic}
    print(json.dumps(msg, indent=1) if as_json else f"pinned ARTEX to {target} ({date}); LICENSE {live_lic[:12]}…")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Track the isolated ARTEX AGPL-3.0 upstream (status/pin; never vendors).")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="compare the pin with upstream main; list new commits; check LICENSE hash")
    p_pin = sub.add_parser("pin", help="move the pin to a reviewed commit (default: upstream main)")
    p_pin.add_argument("--commit", default=None, help="40-hex commit id to pin (default: current upstream main)")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "status":
            return cmd_status(args.json)
        if args.cmd == "pin":
            return cmd_pin(args.commit, args.json)
    except (RuntimeError, subprocess.TimeoutExpired, OSError) as exc:
        print(f"error: {_sanitize(str(exc))[:300]}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
