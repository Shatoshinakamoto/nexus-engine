# This run is marked INVALID: 2026-11-24_104908Z_security-scan_62a8d82

## 2026-11-24 10:50 UTC

Reason: The check needs the reviewed findings inside the scanned range, but since PR #19 merged, origin/main..HEAD holds only the 3 new commits, none of which has a reviewed finding (0 with and 0 without the list), so it proves nothing either way. Not a leak: plain gitleaks over the same commits found none (2026-11-24_104906Z_security-scan_62a8d82). Rerun over c301dea..HEAD, the whole PR #19 history plus the new commits.

The files of the run are kept as they were recorded.
