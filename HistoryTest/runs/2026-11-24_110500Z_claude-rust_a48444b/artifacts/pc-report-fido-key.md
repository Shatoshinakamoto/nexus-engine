# PC report: FIDO-locked code-signing key (manual)

Machine: the owner's Windows 11 PC. Tool: `claude-rust/scripts/fido-signing-key.py` at commit a48444b
(the PSModulePath fix used for attempt 2 is in e2fc5c1). Run from a throwaway git worktree with a
throwaway Python venv built from `requirements-fido-signing.txt` (hash-pinned). The owner's working
tree was not touched. The PIN was never asked for, typed or recorded by Claude.

| Step | Result |
|---|---|
| `enroll --dir %TEMP%\nexus-fido-test\key` (first try) | dialog closed by the owner; tool printed a traceback (fixed in d07041b to one line) |
| `enroll` (second try) | pass. Owner chose Windows Hello rather than the Thetis key, so this enrollment is tied to this PC. PRF extension worked. Certificate thumbprint starting 5B6E69BE (full value in the key folder's signing-key.json), RSA-3072, Code Signing EKU, valid until 2029-11-23. Files written: the certificate (.cer, 1074 B), the key description (.json, 334 B) and the sealed key (.p12, 3544 B) |
| `check --dir` | pass: MAC, thumbprint, self-issued, EKU and dates all verified after unlock |
| Negative check (wrong authenticator) | skipped: owner asked to treat the test as complete |
| `run -- signtool sign /sha1 …` attempt 1 | fail: Import-PfxCertificate gave CouldNotAutoloadMatchingModule because Windows PowerShell 5.1 inherited PowerShell 7's PSModulePath. Fixed in e2fc5c1 |
| `run -- signtool sign /sha1 …` attempt 2 | pass: a copy of an exe was signed. During the run the key was in CurrentUser\My as non-exportable (a PFX export was refused). After the run the certificate was gone from every store, including CurrentUser\CA |
| Get-AuthenticodeSignature on the signed copy | UnknownError ("root certificate which is not trusted"), signer thumbprint matches: expected for self-signed |
| Get-AuthenticodeSignature on a tampered copy | HashMismatch: expected |
| Timestamp | not used in this test |
| Cleanup | worktree, venv and signed copies deleted. Key folder kept at %TEMP%\nexus-fido-test\key at the owner's choice |

Verdict: pass for enroll, check and sign; the negative check was not run, so the overall verdict is partial.
