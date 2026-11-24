# 2026-11-24_105700Z_claude-rust_23df4fc — Self-signed Authenticode signature on copies of the Windows installers: applied, intact, tamper detected, certificate re

- **Date (UTC) / duration:** 2026-11-24T10:57:00Z / not recorded
- **Requested by / task or thread:** NEXUS Desktop redesign thread: self-signed code signing test on the owner's PC
- **Commit / branch / PR:** 23df4fc9f0fa9b3a423a7eeacd4e2ac46dbc1a34 / PR #21
- **Area / components under test:** claude-rust (manual test)
- **Machine:** user PC (Windows)

## What was tested and why

Whether the owner's chosen method (a local self-signed code-signing certificate, Unknown publisher accepted) signs the NSIS and MSI installers of 23df4fc, what Windows reports for such a signature, and that a changed file is detected. This is the evidence for the self-signed rule in signing.mjs.

## How it was run

On copies of the installers: New-SelfSignedCertificate (RSA 3072, SHA-256, non-exportable, 1 day, CurrentUser\My only); Set-AuthenticodeSignature -HashAlgorithm SHA256 without timestamp; Get-AuthenticodeSignature; one flipped byte; signtool verify /pa /v; certificate removed from My and CA and every store checked. Report in artifacts/.

Only a written report of this run is available here: the raw logs are not in this folder.

Collected from `written report from the Claude Code session on the owner's Windows PC (Remote Control)` on 2026-11-24T11:00:40Z.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Both copies signed. Status UnknownError with 'terminated in a root certificate which is not trusted', signer thumbprint matches, SHA-256, no timestamp. Tampered copy: HashMismatch. signtool verify: chain error only. Certificate gone from every store afterwards; originals untouched.

passed 5, failed 0, skipped not counted.

## Failures and analysis

None. The untrusted-root status is expected for a self-signed certificate and is exactly what signing.mjs now accepts with NEXUS_SIGN_SELF_SIGNED=1; HashMismatch is what it refuses.

## Verdict: pass

Every observation matched the expected result.

## How to reproduce

See artifacts/pc-report-self-signed.md and docs/commands/claude-rust-package.md, 'Signing with your own self-signed certificate'.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/pc-report-self-signed.md`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-24_105700Z_claude-rust_23df4fc`
