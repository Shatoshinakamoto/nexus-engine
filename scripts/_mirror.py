"""scripts/_mirror.py -- locates the optional "Python mirror" replay scripts used by the verify-*-requirements.py scripts.

Purpose: several verify scripts end with a check that runs a standalone Python re-implementation ("mirror") of a Rust
module's logic. Those mirrors were written outside the repository and were hard-coded under a developer home folder, so
the check failed with "can't open file" on every other machine. This helper resolves the mirror path from the
environment instead and lets the caller report a SKIP (not a PASS, not a FAIL) when the mirror is not present.

Inputs / trust boundary: environment variable NEXUS_MIRROR_DIR (developer-controlled) and a fixed mirror file name
given by the calling script. Output: a path string. The mirror is executed by the caller as an argument list, never
through a shell (CWE-78). The file name is restricted to [A-Za-z0-9_.-] and cannot leave the directory (CWE-22).
Dependencies: Python standard library only.
"""
import os
import re
from pathlib import Path

# Text a verify script passes as the check detail when the mirror is absent; check() recognises it and prints SKIP.
SKIP_DETAIL = "SKIP: mirror not available (set NEXUS_MIRROR_DIR to the folder holding it)"


def mirror_dir() -> Path:
    """Folder searched for mirrors: $NEXUS_MIRROR_DIR, else scripts/mirrors next to this file."""
    env = os.environ.get("NEXUS_MIRROR_DIR")
    return Path(env) if env else Path(__file__).resolve().parent / "mirrors"


def mirror_path(name: str) -> str:
    """Return the full path of mirror `name` (e.g. "mirror_cmp01.py"), whether or not it exists.

    Security: `name` must match a strict allow-list so it cannot traverse out of the mirror folder (CWE-22).
    """
    if not re.fullmatch(r"mirror_[a-z0-9_]+\.py", name):
        raise ValueError(f"bad mirror name: {name!r}")
    return str(mirror_dir() / name)


def run_mirror_text(name: str, runner) -> str:
    """Run the mirror through `runner(cmd_list)` and return its text, or SKIP_DETAIL when it is missing."""
    p = mirror_path(name)
    if not Path(p).exists():
        return SKIP_DETAIL
    return runner(["python3", p])
