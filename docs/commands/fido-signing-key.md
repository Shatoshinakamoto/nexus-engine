# `claude-rust/scripts/fido-signing-key.py`: a signing key only your FIDO2 security key can unlock

**Purpose.** Keeps one fixed, self-signed code-signing key for the NEXUS Desktop installers. The key is stored on
disk only in encrypted form, and only your FIDO2 security key (for example a Thetis FIDO key) can unlock it: touch,
plus its PIN when it has one. A FIDO key cannot sign files itself, so here it is the lock. At signing time the script
unlocks the key, puts it in your Windows certificate store as non-exportable for exactly one command (normally
`package.mjs --sign`), and removes it again. Owner's request of 2026-11-24. Windows still shows the signed installers
as from an **unknown publisher**, because the certificate is self-signed (see
[`claude-rust-package.md`](./claude-rust-package.md), "Signing with your own self-signed certificate").

**Synopsis.**

```
python -I claude-rust/scripts/fido-signing-key.py enroll  --dir <new folder> [--subject <CN>] [--years <1-5>]
python -I claude-rust/scripts/fido-signing-key.py check   --dir <folder>
python -I claude-rust/scripts/fido-signing-key.py run     --dir <folder> -- <program> [arguments...]
python -I claude-rust/scripts/fido-signing-key.py cleanup --dir <folder>
```

**Privileges.** An ordinary user. The security key is reached through the Windows WebAuthn API, which needs no
administrator rights; the certificate goes into the current user's store only. On Linux and macOS, `enroll` and
`check` talk to the key over USB HID (Linux may need the usual udev rule for FIDO keys); `run` is Windows only.

## Setup

Install the two pinned libraries into a virtual environment of their own, with their hashes checked:

```powershell
python -m venv $env:USERPROFILE\.venv-fido
& $env:USERPROFILE\.venv-fido\Scripts\python -m pip install --require-hashes --only-binary :all: -r claude-rust\scripts\requirements-fido-signing.txt
```

## Commands and options

| Command / option | Type | Default | Allowed values | What it does |
|---|---|---|---|---|
| `enroll` | command | | | Registers a credential on the security key (1 touch), unlocks it once (1 touch), makes an RSA-3072 key and a self-signed certificate, and writes the three files below. Refuses a folder that is not empty. |
| `check` | command | | | Unlocks the key (1 touch) and checks it: the file's MAC, the certificate's thumbprint, self-issued, Code Signing, valid today. Puts nothing anywhere. |
| `run` | command | | | Unlocks the key (1 touch), imports it into `Cert:\CurrentUser\My` as non-exportable, runs the program with `NEXUS_SIGN_CERT_SHA1=<thumbprint>` and `NEXUS_SIGN_SELF_SIGNED=1`, and removes the certificate and its key afterwards, also after an error or Ctrl-C. Exits with the program's exit code. |
| `cleanup` | command | | | Removes the certificate from the store if a run was cut off (for example by a power loss). No touch needed. |
| `--dir` | folder | (required) | | The key folder. |
| `--subject` | text | `NEXUS Desktop (self-signed)` | 1 to 64 printable ASCII characters | The certificate's common name, shown as the publisher name inside the signature. |
| `--years` | integer | 3 | 1 to 5 | How long the certificate is valid. |
| `--` | | | | Ends the script's own options; everything after it is the program and its arguments, run without a shell. |

**Environment variables.** Read: none of its own. Set for the program under `run`: `NEXUS_SIGN_CERT_SHA1`,
`NEXUS_SIGN_SELF_SIGNED`. Used internally to hand paths to PowerShell: `NEXUS_FIDO_P12`, `NEXUS_FIDO_THUMBPRINT`.

**Exit codes.** 0 done; 1 or a message on stderr when something was refused; under `run`, the program's own code.

## Files in the key folder

| File | Secret? | Contents |
|---|---|---|
| `signing-key.p12` | encrypted | The private key and certificate, PKCS#12 with PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC) and an HMAC-SHA256 MAC. Its password is never stored: it is derived from the security key every time. |
| `signing-key.json` | no | Version, the tool's relying-party id `nexus-desktop-signing.invalid`, the credential id, the random PRF salt, the certificate's thumbprint, subject and expiry date. |
| `signing-cert.cer` | no | The public certificate. Give it to computers you want to trust your installers (import into their Trusted Publishers and Trusted Root stores, at your own choice and risk). |

## Examples

```powershell
# Basic: make the key once.
python -I claude-rust\scripts\fido-signing-key.py enroll --dir D:\keys\nexus-signing

# Common: package and sign the Windows installers with it (signtool from the Windows SDK).
$env:NEXUS_SIGNTOOL = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe"
python -I claude-rust\scripts\fido-signing-key.py run --dir D:\keys\nexus-signing -- `
  node claude-rust\scripts\package.mjs --out $env:TEMP\nexus-signed --bundles nsis,msi --services target\release --sign

# Advanced: after an interrupted run, make sure nothing is left in the store.
python -I claude-rust\scripts\fido-signing-key.py cleanup --dir D:\keys\nexus-signing
```

## How it is secure

- **The lock.** The PKCS#12 password is HKDF-SHA256 over the security key's PRF (hmac-secret) output for a random
  32-byte salt, bound to the credential id (NIST SP 800-56C). The security key computes it inside itself from a
  secret that never leaves it, so a copy of the folder cannot be unlocked without that key (CWE-522, CWE-312). The
  PIN, when the key has one, is typed into Windows' own dialog and never seen by this script (CWE-308).
- **The key file.** PBES2 with AES-256 and an HMAC-SHA256 MAC checked before use (CWE-353); RSA-3072 and SHA-256
  (NIST SP 800-131A); the certificate is not a CA, Digital Signature only, Code Signing only. The files are created
  with owner-only permissions and never overwritten (CWE-276).
- **In use.** The key is in the store only while the one command runs, non-exportable, and removed in a `finally`
  block; `cleanup` covers a crash (NIST AC-6).
- **No shell.** Programs run from argument lists; PowerShell runs fixed text, gets the password on standard input and
  paths through environment variables, so neither appears in a command line (CWE-78, CWE-214).
- **Input checks.** `signing-key.json` is validated with allow-lists, and the certificate inside the key file must be
  the one the record names (CWE-20).

## Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| fido2 (Yubico) | 2.2.1 | FIDO2/WebAuthn client; on Windows the system WebAuthn API | OSV.dev: none, 2026-11-24 |
| cryptography | 50.0.2 | key generation, certificate, PKCS#12, HKDF | OSV.dev: none, 2026-11-24 |
| cffi, pycparser | 2.1.1, 3.12 | dependencies of cryptography | OSV.dev: none, 2026-11-24 |

All four are pinned with the SHA-256 of every file PyPI offers, in
[`requirements-fido-signing.txt`](../../claude-rust/scripts/requirements-fido-signing.txt).

## Limitations and known risks

- **Lose the security key, lose the signing key.** There is no copy of the password. Installers signed before keep
  their signatures; you enroll a new key and certificate, and computers that trusted the old one must trust the new
  one. Keep the folder backed up; the backup is safe without the security key.
- **Self-signed.** Other computers and SmartScreen show an unknown publisher. For installers that everyone trusts,
  use a certificate authority, Azure Trusted Signing or SignPath Foundation.
- **While `run` runs,** any program running as you could use the key in the store. Sign on a computer you trust and
  run nothing else meanwhile.
- **Windows Hello instead of a security key.** If you pick this computer's passkey (Windows Hello) in the dialog,
  the key is locked by this computer's TPM rather than by your security key, and only this computer can unlock it.
  To tie it to a security key, enroll a new folder and choose "Security key" in the dialog.
- **Keep the folder somewhere lasting,** not under `%TEMP%`, which cleanup tools may empty.
- **PRF support** is needed on the security key (most FIDO2 keys have hmac-secret) and in Windows' WebAuthn API.

## Troubleshooting

| Message | Fix |
|---|---|
| `this security key does not support the PRF (hmac-secret) extension` | Use a FIDO2 key that has hmac-secret. |
| `the security key returned no PRF secret` | It is another security key, or Windows' WebAuthn API is too old for PRF; update Windows. |
| `the signing key did not unlock` | Another security key, or `signing-key.p12` was changed. |
| `the certificate is not valid today` | It has expired: enroll a new folder. |
| `WARNING: could not remove certificate` | Run `cleanup --dir <folder>`. |
| `the security-key dialog was closed or timed out` | Run the command again and touch the key when Windows asks. |
| `CouldNotAutoloadMatchingModule` from Import-PfxCertificate | Fixed in the tool (it no longer passes PowerShell 7's `PSModulePath` to Windows PowerShell 5.1); update your copy. |

## Test evidence

See [`features/claude-desktop.md`](../features/claude-desktop.md) section 8, "FIDO-locked signing key":

- Owner's PC, manual, partial (enroll, check and sign passed; wrong-authenticator check not run):
  [`2026-11-24_110500Z_claude-rust_a48444b`](../../HistoryTest/runs/2026-11-24_110500Z_claude-rust_a48444b/RUN.md)
- Unit tests, 11 of 11: [`2026-11-24_112104Z_claude-rust_f2ed766`](../../HistoryTest/runs/2026-11-24_112104Z_claude-rust_f2ed766/RUN.md)
- Packaging-script tests, 14 of 14: [`2026-11-24_112111Z_claude-rust_f2ed766`](../../HistoryTest/runs/2026-11-24_112111Z_claude-rust_f2ed766/RUN.md)
