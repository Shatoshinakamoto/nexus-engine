# Notes for 2026-11-23_200018Z_security-scan_0a5d877

## 2026-11-23 20:13 UTC

Correction: this fail is a fault in the check, not in the repository. gitleaks 8.30.1 always reads .gitleaksignore from the folder it scans (cmd/root.go, lines 317 to 319), as well as the file named by --gitleaks-ignore-path. A scan of the repository's commits scans the repository folder, so --gitleaks-ignore-path /nonexistent did not turn the list off, and the reviewed finding stayed hidden: hence 0 findings. The fixed check (2026-11-23_201231Z_security-scan_0a5d877) scans a clone without a checkout, once with and once without the list: 0 findings with it, and without it 4, all claude-rust/parity/fixtures.json:generic-api-key:10 (2 in ddec7f5, 2 in 4eeb097); it passes. The verdict here stays fail as recorded.
