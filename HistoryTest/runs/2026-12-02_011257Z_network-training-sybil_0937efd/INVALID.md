# This run is marked INVALID: 2026-12-02_011257Z_network-training-sybil_0937efd

## 2026-12-02 01:13 UTC

Reason: Script bug, not a result: grep -q closed the pipe early, so under pipefail the check read as 'did not fail' although the log shows the expected panic 'the Sybil minority dragged the round'. Re-run with the output captured to a file first.

The files of the run are kept as they were recorded.
