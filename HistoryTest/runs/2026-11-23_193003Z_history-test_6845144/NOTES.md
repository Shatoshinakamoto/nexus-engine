# Notes for 2026-11-23_193003Z_history-test_6845144

## 2026-11-23 19:48 UTC

Precision about the cause: the run folders have been stored byte for byte since the archive was created, by HistoryTest/.gitattributes (runs/** -text, commit 5900045). The root .gitattributes rule HistoryTest/** -text added in 6845144 repeats it for the whole folder (INDEX.csv and README.md too). This run shows that the run folders keep their checksums on a Windows checkout with core.autocrlf=true; it does not tell the two rules apart.
