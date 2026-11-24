# Notes for 2026-11-23_200022Z_security-scan_0a5d877

## 2026-11-23 20:13 UTC

Correction: the two hits are the scanner copies archived by 2026-11-23_153520Z_security-scan_d0a5f67 and 2026-11-23_192239Z_security-scan_4eeb097, whose pattern holds the characters raw; no product, doc or script file holds them. This run's own scanner (artifacts/hidden_unicode_scan.py) holds them raw too: its pattern was written with escape sequences through a tool that turned them into the characters themselves, so its docstring's claim that the file holds none of them is wrong. The scan's result is not affected (a pattern with raw characters matches the same characters). Replaced by 2026-11-23_200818Z_security-scan_0a5d877, whose scanner builds its pattern with chr(), checks it, is run with controls and passes its own scan.
