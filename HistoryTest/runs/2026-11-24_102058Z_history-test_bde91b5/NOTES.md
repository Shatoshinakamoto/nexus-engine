# Notes for 2026-11-24_102058Z_history-test_bde91b5

## 2026-11-24 10:21 UTC

Analysis: the one finding is not a changed run. Commit b181ead picked up the recorder's working folder HistoryTest/runs/.packing-mar4pbnh/ (raw output of the packaging run that was still in progress when the docs were committed); it was gone by bde91b5, which the append-only check reads as a deletion. Reviewed: 57 lines of build output (interface build, gateway bundle, cargo lines with the repository path), no keys, tokens or personal data. Fix: .gitignore now ignores HistoryTest/runs/.packing-*/, and the branch is pushed so later checks compare with a base without the folder. The next archive check is recorded as its own run.
