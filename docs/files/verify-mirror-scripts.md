# Python mirror scripts for the `verify-*-requirements.py` checks

**What it is.** 57 of the `scripts/verify-*-requirements.py` scripts end with a check "Python mirror replays ...", which runs a standalone Python re-implementation (a "mirror") of a Rust module's logic and expects it to print `checks passed`. The mirrors were written outside the repository and the scripts hard-coded `/home/user/patches/mirror_<id>.py`, so on any other machine every one of those checks failed with `can't open file`. No mirror file has ever been committed to this repository.

**How it works now.** `scripts/_mirror.py` looks for `mirror_<id>.py` in `$NEXUS_MIRROR_DIR`, or in `scripts/mirrors/` when the variable is not set. If the file is there it is run exactly as before (argument list, no shell). If it is not, the check prints `[SKIP] ... (SKIP: mirror not available ...)`. A skip is **not** a pass: it is not counted in the `N/M checks passed` line and it is visible in the output. A mirror that exists and fails still fails the script.

**Allowed names.** `mirror_[a-z0-9_]+\.py` only; anything else is rejected, so a name cannot leave the mirror folder (CWE-22).

**Security.** Mirrors are executable code. Only point `NEXUS_MIRROR_DIR` at a folder you control and have reviewed (CWE-427, CWE-829). Review of a mirror is the same as review of any script in `scripts/`.

**Entries.** One per verify script that has the check; the list is `grep -l mirror_ scripts/verify-*.py`. Added 2026-11-28 by the script-testing thread at the owner's request to make every script runnable.

**Open item.** The mirrors themselves are not in the repository, so the 47 skipped checks are unverified. Bug ledger entry RRB-070 tracks writing or recovering them.
