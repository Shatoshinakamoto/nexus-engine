#!/usr/bin/env python3
"""
File: claude-rust/scripts/fido-signing-key.py
Purpose: A FIDO-locked code-signing key for the NEXUS Desktop installers (owner's request of 2026-11-24): one fixed,
         self-signed code-signing key and certificate, kept on disk only in encrypted form, that can be unlocked
         only with the owner's FIDO2 security key (touch, and its PIN when it has one). A FIDO key cannot sign files
         itself; here it is the lock. At signing time this script unlocks the key, puts it in the current user's
         Windows certificate store as non-exportable for the length of one command (normally package.mjs --sign),
         and removes it again afterwards.

Commands (Windows; see docs/commands/fido-signing-key.md):
  enroll --dir <new folder> [--subject <CN>] [--years <1-5>]
      Registers a credential on the security key, makes an RSA-3072 key and a self-signed code-signing certificate,
      and writes signing-key.p12 (encrypted), signing-key.json (public data) and signing-cert.cer (public).
  check --dir <folder>
      Unlocks the key with the security key and checks it, without putting it anywhere.
  run --dir <folder> -- <program> [arguments...]
      Unlocks the key, imports it into Cert:\\CurrentUser\\My as non-exportable, runs the program with
      NEXUS_SIGN_CERT_SHA1 and NEXUS_SIGN_SELF_SIGNED=1 set, then removes the certificate and its key from the store.
  cleanup --dir <folder>
      Removes the certificate from the store if an interrupted run left it there.

Inputs: the arguments above; the security key (through the Windows WebAuthn API, which shows its own dialog for touch
        and PIN); the files in --dir (signing-key.json is untrusted input and is validated).
Outputs: the files above; the program's exit code for `run`.
Security:
  - The key's password is never stored or typed: it is HKDF-SHA256 over the security key's PRF (hmac-secret) output
    for a random salt and this credential, so the encrypted file is useless without that security key (NIST SP
    800-57 key wrapping, SP 800-56C KDF; CWE-522, CWE-312). A copy of the folder alone cannot sign.
  - PKCS#12 with PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC) and an HMAC-SHA256 MAC, checked before use (CWE-353).
    RSA-3072 and SHA-256 (NIST SP 800-131A). The certificate: not a CA, Digital Signature only, Code Signing only.
  - In the store the key is non-exportable and present only while the one command runs; removal runs in `finally`,
    also after an error or Ctrl-C, and `cleanup` covers a power loss (least privilege in time, NIST AC-6).
  - No shell anywhere: programs run from argument lists (CWE-78). PowerShell runs fixed script text and gets the
    password on standard input and the paths and thumbprint through environment variables (CWE-214: not in the
    command line other processes can read).
  - The security key needs no administrator rights on Windows (the system WebAuthn API); nothing is installed.
  - signing-key.json is validated with allow-lists (CWE-20); the certificate in the file must match its recorded
    thumbprint (SHA-1 is only Windows' certificate name here, not a security digest).
Dependencies: Python 3.10+; fido2 2.2.1 (Yubico) and cryptography 50.0.2, pinned with hashes in
  requirements-fido-signing.txt; Windows PowerShell 5.1 for the certificate store.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Protocol

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

VERSION = 1
# A name that never resolves (RFC 2606): the credential belongs to this tool, not to any website.
RP_ID = "nexus-desktop-signing.invalid"
ORIGIN = f"https://{RP_ID}"
KDF_INFO = b"NEXUS Desktop code-signing key v1"
FILES = {"p12": "signing-key.p12", "json": "signing-key.json", "cer": "signing-cert.cer"}
B64URL = re.compile(r"^[A-Za-z0-9_-]{16,1400}$")
HEX40 = re.compile(r"^[0-9A-F]{40}$")


class PrfAuthenticator(Protocol):
    """What the script needs from a security key: register once, then a secret per (credential, salt)."""

    def register(self) -> bytes:
        """Creates a credential with PRF for RP_ID and returns its id."""

    def secret(self, credential_id: bytes, salt: bytes) -> bytes:
        """Returns the 32-byte PRF output for the credential and salt (needs touch, and the PIN when set)."""


class FidoAuthenticator:
    """The real security key through python-fido2: the Windows WebAuthn API on Windows, USB HID elsewhere."""

    def __init__(self) -> None:
        from fido2.client import DefaultClientDataCollector

        collector = DefaultClientDataCollector(ORIGIN)
        if sys.platform == "win32":
            from fido2.client.windows import WindowsClient

            if not WindowsClient.is_available():
                raise SystemExit("the Windows WebAuthn API is not available (Windows 10 1903 or newer is needed)")
            self.client = WindowsClient(collector)
        else:
            from fido2.client import Fido2Client, UserInteraction
            from fido2.hid import CtapHidDevice

            device = next(CtapHidDevice.list_devices(), None)
            if device is None:
                raise SystemExit("no FIDO2 security key found; plug it in")

            class Touch(UserInteraction):
                def prompt_up(self) -> None:
                    print("Touch your security key...", file=sys.stderr)

            self.client = Fido2Client(device, collector, user_interaction=Touch())

    def register(self) -> bytes:
        result = self.client.make_credential(
            {
                "rp": {"id": RP_ID, "name": "NEXUS Desktop code signing"},
                "user": {"id": secrets.token_bytes(16), "name": "nexus-desktop-signing", "displayName": "NEXUS Desktop signing key"},
                "challenge": secrets.token_bytes(32),
                # ES256 and EdDSA first, RS256 last; any is fine, the credential's signature is not used.
                "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -257}],
                # SECURITY: the PIN is asked when the security key has one (CWE-308: touch alone is weaker).
                "authenticatorSelection": {"residentKey": "discouraged", "userVerification": "preferred"},
                "extensions": {"prf": {}},
            }
        )
        prf = result.client_extension_results.prf
        # Some Windows versions do not report PRF at registration; the first unlock then shows whether it works.
        if prf is not None and prf.enabled is False:
            raise SystemExit("this security key does not support the PRF (hmac-secret) extension, so it cannot lock a key")
        return result.response.attestation_object.auth_data.credential_data.credential_id

    def secret(self, credential_id: bytes, salt: bytes) -> bytes:
        response = self.client.get_assertion(
            {
                "rpId": RP_ID,
                "challenge": secrets.token_bytes(32),
                "allowCredentials": [{"type": "public-key", "id": credential_id}],
                "userVerification": "preferred",
                "extensions": {"prf": {"eval": {"first": salt}}},
            }
        ).get_response(0)
        prf = response.client_extension_results.prf
        if not prf or not prf.results or not prf.results.first:
            raise SystemExit("the security key returned no PRF secret; is it the key this folder was made with?")
        return bytes(prf.results.first)


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    # SECURITY: allow-listed alphabet and length before decoding (CWE-20).
    if not isinstance(text, str) or not B64URL.match(text):
        raise ValueError("not a base64url value of the expected size")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def derive_password(prf_secret: bytes, credential_id: bytes) -> bytes:
    """
    The PKCS#12 password: HKDF-SHA256 over the PRF secret, bound to this tool and credential.
    @param prf_secret 32 bytes from the security key. @param credential_id the credential it came from.
    @returns 43 ASCII characters (256 bits, base64url), as bytes.
    Security: a 256-bit key-derived password, never stored; HKDF per NIST SP 800-56C.
    """
    if len(prf_secret) != 32:
        raise ValueError("the PRF secret must be 32 bytes")
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=KDF_INFO + b"|" + credential_id).derive(prf_secret)
    return b64e(key).encode("ascii")


def windows_thumbprint(cert: x509.Certificate) -> str:
    """Windows' name for a certificate: SHA-1 of its DER bytes, as 40 upper-case hex characters (identification only)."""
    return cert.fingerprint(hashes.SHA1()).hex().upper()  # noqa: S324 - an identifier Windows uses, not a security digest


def make_certificate(subject: str, years: int) -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
    """
    A new RSA-3072 key and its self-signed code-signing certificate.
    @param subject the common name (1 to 64 printable characters). @param years validity, 1 to 5.
    Security: not a CA, Digital Signature only, Code Signing only, random serial, SHA-256 (NIST SP 800-131A).
    """
    if not re.fullmatch(r"[\x20-\x7e]{1,64}", subject):
        raise SystemExit("--subject must be 1 to 64 printable ASCII characters")
    if not 1 <= years <= 5:
        raise SystemExit("--years must be 1 to 5")
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)])
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=10))
        .not_valid_after(now + dt.timedelta(days=365 * years))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                          key_agreement=False, key_cert_sign=False, crl_sign=False, encipher_only=False, decipher_only=False),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def seal(key: rsa.RSAPrivateKey, cert: x509.Certificate, password: bytes) -> bytes:
    """PKCS#12 with PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC) and an HMAC-SHA256 MAC, which Windows 10 1709+ imports."""
    enc = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(100_000)
        .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
        .hmac_hash(hashes.SHA256())
        .build(password)
    )
    return pkcs12.serialize_key_and_certificates(b"NEXUS Desktop signing key", key, cert, None, enc)


def write_private(path: Path, data: bytes) -> None:
    """Writes a new file readable only by its owner; refuses to overwrite (CWE-276, CWE-59)."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def enroll(folder: Path, subject: str, years: int, auth: PrfAuthenticator) -> dict:
    """Creates the folder's three files; returns the public record."""
    if folder.exists() and any(folder.iterdir()):
        raise SystemExit(f"{folder} is not empty; enroll writes into a new or empty folder")
    folder.mkdir(parents=True, exist_ok=True)
    print("Registering with your security key (touch it, and enter its PIN if asked)...", file=sys.stderr)
    credential_id = auth.register()
    salt = secrets.token_bytes(32)
    print("Touch your security key again to make the lock...", file=sys.stderr)
    password = derive_password(auth.secret(credential_id, salt), credential_id)
    key, cert = make_certificate(subject, years)
    record = {
        "version": VERSION,
        "rpId": RP_ID,
        "credentialId": b64e(credential_id),
        "prfSalt": b64e(salt),
        "thumbprint": windows_thumbprint(cert),
        "subject": subject,
        "notAfter": cert.not_valid_after_utc.isoformat(),
    }
    write_private(folder / FILES["p12"], seal(key, cert, password))
    write_private(folder / FILES["cer"], cert.public_bytes(serialization.Encoding.DER))
    write_private(folder / FILES["json"], (json.dumps(record, indent=2) + "\n").encode("utf-8"))
    return record


def load_record(folder: Path) -> dict:
    """Reads and validates signing-key.json (untrusted input, CWE-20)."""
    try:
        raw = json.loads((folder / FILES["json"]).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise SystemExit(f"cannot read {FILES['json']}: {e}") from None
    if not isinstance(raw, dict) or raw.get("version") != VERSION or raw.get("rpId") != RP_ID:
        raise SystemExit(f"{FILES['json']} is not a version {VERSION} record of this tool")
    try:
        b64d(raw["credentialId"])
        if len(b64d(raw["prfSalt"])) != 32:
            raise ValueError("salt")
    except (KeyError, ValueError):
        raise SystemExit(f"{FILES['json']} has a damaged credential id or salt") from None
    if not isinstance(raw.get("thumbprint"), str) or not HEX40.match(raw["thumbprint"]):
        raise SystemExit(f"{FILES['json']} has a damaged thumbprint")
    return raw


def unlock(folder: Path, auth: PrfAuthenticator) -> tuple[dict, bytes, bytes]:
    """
    Unlocks the key with the security key and checks it.
    @returns (record, PKCS#12 bytes, password).
    Security: the PKCS#12 MAC proves the file is unchanged and the password right (CWE-353); the certificate must
    be the one the record names, self-issued, for code signing and within its dates (fail closed).
    """
    record = load_record(folder)
    data = (folder / FILES["p12"]).read_bytes()
    credential_id = b64d(record["credentialId"])
    print("Touch your security key to unlock the signing key (and enter its PIN if asked)...", file=sys.stderr)
    password = derive_password(auth.secret(credential_id, b64d(record["prfSalt"])), credential_id)
    try:
        key, cert, _ = pkcs12.load_key_and_certificates(data, password)
    except ValueError:
        raise SystemExit("the signing key did not unlock: wrong security key, or the file was changed") from None
    if key is None or cert is None:
        raise SystemExit(f"{FILES['p12']} holds no key and certificate")
    if windows_thumbprint(cert) != record["thumbprint"]:
        raise SystemExit("the certificate in the key file is not the one signing-key.json names")
    if cert.subject != cert.issuer:
        raise SystemExit("the certificate is not self-issued")
    if ExtendedKeyUsageOID.CODE_SIGNING not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
        raise SystemExit("the certificate is not for code signing")
    now = dt.datetime.now(dt.timezone.utc)
    if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
        raise SystemExit(f"the certificate is not valid today (valid until {cert.not_valid_after_utc:%Y-%m-%d}); enroll a new one")
    return record, data, password


# Fixed PowerShell texts; every input comes through standard input or an environment variable.
PS_IMPORT = (
    "$ErrorActionPreference = 'Stop'; "
    "$pw = ConvertTo-SecureString -String ([Console]::In.ReadLine()) -AsPlainText -Force; "
    "$c = Import-PfxCertificate -FilePath $env:NEXUS_FIDO_P12 -CertStoreLocation Cert:\\CurrentUser\\My -Password $pw; "
    "if ($c.Thumbprint -ne $env:NEXUS_FIDO_THUMBPRINT) { Remove-Item -LiteralPath ('Cert:\\CurrentUser\\My\\' + $c.Thumbprint) -DeleteKey; throw 'imported another certificate' }"
)
PS_REMOVE = (
    "$p = 'Cert:\\CurrentUser\\My\\' + $env:NEXUS_FIDO_THUMBPRINT; "
    "if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -DeleteKey -ErrorAction Stop }; "
    "if (Test-Path -LiteralPath $p) { exit 1 }"
)


def powershell(script: str, env_extra: dict, stdin: bytes | None = None) -> subprocess.CompletedProcess:
    """Runs fixed PowerShell text from an argument list, never through a shell (CWE-78)."""
    # Windows PowerShell 5.1 must load its own modules: a PSModulePath inherited from PowerShell 7 makes it load 7's
    # Microsoft.PowerShell.Security and fail (CouldNotAutoloadMatchingModule, found on the owner's PC). Without the
    # variable, 5.1 uses its default module folders.
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    env.update(env_extra)
    return subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], input=stdin, env=env, capture_output=True, shell=False, check=False)


def remove_from_store(thumbprint: str) -> bool:
    r = powershell(PS_REMOVE, {"NEXUS_FIDO_THUMBPRINT": thumbprint})
    return r.returncode == 0


def run_with_key(folder: Path, argv: list[str], auth: PrfAuthenticator) -> int:
    """Imports the unlocked key for one command and always removes it afterwards; returns the command's exit code."""
    if sys.platform != "win32":
        raise SystemExit("`run` uses the Windows certificate store; it runs on Windows only")
    if not argv:
        raise SystemExit("give the program to run after --")
    record, data, password = unlock(folder, auth)
    thumb = record["thumbprint"]
    imported = False
    try:
        # Import-PfxCertificate needs a file: the same encrypted file, from a private temporary folder.
        with tempfile.TemporaryDirectory(prefix="nexus-fido-") as tmp:
            p12 = Path(tmp) / "k.p12"
            write_private(p12, data)
            r = powershell(PS_IMPORT, {"NEXUS_FIDO_P12": str(p12), "NEXUS_FIDO_THUMBPRINT": thumb}, password + b"\n")
        imported = True  # a failed import may still have added it; removal below is harmless if it did not
        if r.returncode != 0:
            lines = r.stderr.decode("utf-8", "replace").strip().splitlines()
            raise SystemExit("could not put the key in the certificate store" + (f": {lines[-1][:300]}" if lines else ""))
        print(f"signing key {thumb} is in Cert:\\CurrentUser\\My (non-exportable) for this command", file=sys.stderr)
        env = {**os.environ, "NEXUS_SIGN_CERT_SHA1": thumb, "NEXUS_SIGN_SELF_SIGNED": "1"}
        return subprocess.run(argv, env=env, shell=False, check=False).returncode
    finally:
        if imported and not remove_from_store(thumb):
            print(f"WARNING: could not remove certificate {thumb}; run: fido-signing-key.py cleanup --dir {folder}", file=sys.stderr)
        elif imported:
            print("signing key removed from the certificate store", file=sys.stderr)


def main(argv: list[str], auth_factory=FidoAuthenticator) -> int:
    parser = argparse.ArgumentParser(prog="fido-signing-key.py", description="A code-signing key locked by a FIDO2 security key.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll", help="make the key, locked by your security key")
    e.add_argument("--dir", required=True, type=Path)
    e.add_argument("--subject", default="NEXUS Desktop (self-signed)")
    e.add_argument("--years", type=int, default=3)
    for name, text in (("check", "unlock and check, without using the key"), ("cleanup", "remove a certificate a broken run left in the store")):
        sub.add_parser(name, help=text).add_argument("--dir", required=True, type=Path)
    r = sub.add_parser("run", help="run one command with the key in the store, then remove it")
    r.add_argument("--dir", required=True, type=Path)
    r.add_argument("command", nargs=argparse.REMAINDER)
    a = parser.parse_args(argv)
    if a.cmd == "cleanup":
        thumb = load_record(a.dir)["thumbprint"]
        ok = remove_from_store(thumb)
        print("removed or not present" if ok else "could not remove it", file=sys.stderr)
        return 0 if ok else 1
    auth = auth_factory()
    if a.cmd == "enroll":
        rec = enroll(a.dir, a.subject, a.years, auth)
        print(f"enrolled: certificate {rec['thumbprint']} ({rec['subject']}), valid until {rec['notAfter'][:10]}")
        print("Keep this folder, and keep the security key: without it the signing key cannot be unlocked.")
        return 0
    if a.cmd == "check":
        rec, _, _ = unlock(a.dir, auth)
        print(f"unlocked and checked: certificate {rec['thumbprint']} ({rec['subject']})")
        return 0
    command = a.command[1:] if a.command[:1] == ["--"] else a.command
    return run_with_key(a.dir, command, auth)


def entry(argv: list[str]) -> int:
    """main() with security-key errors turned into one plain line (no traceback, CWE-209)."""
    try:
        return main(argv)
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)
        return 130
    except Exception as e:  # noqa: BLE001 - fido2 and Windows errors are reported, not shown as a traceback
        if type(e).__name__ != "ClientError":
            raise
        cause = getattr(e, "cause", None) or e
        text = str(cause)
        if "cancel" in text.lower():
            print("the security-key dialog was closed or timed out before a touch; nothing was changed", file=sys.stderr)
        else:
            print(f"the security key refused: {text[:300]}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(entry(sys.argv[1:]))
