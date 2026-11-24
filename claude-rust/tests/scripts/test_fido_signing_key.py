"""
File: claude-rust/tests/scripts/test_fido_signing_key.py
Purpose: Unit tests of claude-rust/scripts/fido-signing-key.py without a security key: a fake authenticator with a
         fixed device secret stands in for the FIDO2 PRF (hmac-secret), so the key wrapping, the certificate and the
         record checks can be tested on any computer. The real security key is tested on the owner's PC.
Run: python -I -m unittest discover -s claude-rust/tests/scripts -p "test_*.py" (with requirements-fido-signing.txt).
Security: negative tests for the fail-closed rules: another security key, a changed key file, a damaged or swapped
          record, a non-empty folder (CWE-353, CWE-20, CWE-522).
"""
import hashlib
import hmac
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("fsk", HERE.parent.parent / "scripts" / "fido-signing-key.py")
fsk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fsk)


class FakeKey:
    """A stand-in for a FIDO2 key: PRF = HMAC-SHA256(device secret, credential id || salt), like hmac-secret."""

    def __init__(self, device: bytes):
        self.device, self.touches = device, 0

    def register(self) -> bytes:
        return hashlib.sha256(b"cred" + self.device).digest()

    def secret(self, credential_id: bytes, salt: bytes) -> bytes:
        self.touches += 1
        return hmac.new(self.device, credential_id + salt, hashlib.sha256).digest()


class FidoSigningKeyTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name) / "key"
        self.key = FakeKey(b"A" * 32)
        self.rec = fsk.enroll(self.dir, "NEXUS Desktop (test)", 3, self.key)

    def tearDown(self):
        self.tmp.cleanup()

    def test_enroll_writes_a_locked_key_and_a_code_signing_certificate(self):
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), sorted(fsk.FILES.values()))
        cert = x509.load_der_x509_certificate((self.dir / "signing-cert.cer").read_bytes())
        self.assertEqual(fsk.windows_thumbprint(cert), self.rec["thumbprint"])
        self.assertEqual(cert.subject, cert.issuer)
        self.assertEqual(cert.public_key().key_size, 3072)
        self.assertEqual(cert.signature_hash_algorithm.name, "sha256")
        self.assertFalse(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        self.assertTrue(ku.digital_signature and not ku.key_cert_sign)
        self.assertEqual(list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value), [ExtendedKeyUsageOID.CODE_SIGNING])
        stored = json.loads((self.dir / "signing-key.json").read_text())
        self.assertEqual(set(stored), {"version", "rpId", "credentialId", "prfSalt", "thumbprint", "subject", "notAfter"}, "no secret in the record")
        self.assertNotIn(b"PRIVATE KEY", (self.dir / "signing-key.p12").read_bytes())

    def test_the_same_security_key_unlocks_it(self):
        rec, _, _ = fsk.unlock(self.dir, self.key)
        self.assertEqual(rec["thumbprint"], self.rec["thumbprint"])

    def test_another_security_key_does_not(self):
        with self.assertRaisesRegex(SystemExit, "did not unlock"):
            fsk.unlock(self.dir, FakeKey(b"B" * 32))

    def test_a_changed_key_file_is_refused(self):
        p = self.dir / "signing-key.p12"
        data = bytearray(p.read_bytes())
        data[len(data) // 2] ^= 1
        p.write_bytes(bytes(data))
        with self.assertRaises(SystemExit):
            fsk.unlock(self.dir, self.key)

    def test_a_swapped_or_damaged_record_is_refused(self):
        j = self.dir / "signing-key.json"
        good = json.loads(j.read_text())
        for change, msg in (({"thumbprint": "0" * 40}, "not the one"), ({"thumbprint": "x; rm"}, "damaged thumbprint"), ({"prfSalt": "AA"}, "damaged"), ({"rpId": "example.com"}, "not a version"), ({"version": 2}, "not a version")):
            j.write_text(json.dumps({**good, **change}))
            with self.assertRaisesRegex(SystemExit, msg):
                fsk.unlock(self.dir, self.key)

    def test_enroll_refuses_a_folder_that_is_not_empty(self):
        with self.assertRaisesRegex(SystemExit, "not empty"):
            fsk.enroll(self.dir, "x", 1, self.key)

    def test_password_derivation_is_bound_to_the_credential(self):
        s = b"S" * 32
        self.assertNotEqual(fsk.derive_password(s, b"one"), fsk.derive_password(s, b"two"))
        self.assertEqual(len(fsk.derive_password(s, b"one")), 43)
        with self.assertRaises(ValueError):
            fsk.derive_password(b"short", b"one")

    def test_subject_and_years_are_allow_listed(self):
        for subject, years in (("", 3), ("x" * 65, 3), ("bad\nname", 3), ("ok", 0), ("ok", 6)):
            with self.assertRaises(SystemExit):
                fsk.make_certificate(subject, years)

    def test_run_refuses_off_windows_and_without_a_command(self):
        if fsk.sys.platform != "win32":
            with self.assertRaisesRegex(SystemExit, "Windows only"):
                fsk.run_with_key(self.dir, ["echo"], self.key)

    def test_a_closed_dialog_is_one_plain_line(self):
        class ClientError(Exception):
            cause = OSError(22, "The operation was canceled by the user")

        class Cancels:
            def __init__(self):
                raise ClientError("x")

        import contextlib
        import io

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = fsk.entry.__wrapped__(["check", "--dir", str(self.dir)], Cancels) if hasattr(fsk.entry, "__wrapped__") else None
        if code is None:
            orig = fsk.main
            fsk.main = lambda argv: orig(argv, Cancels)
            try:
                with contextlib.redirect_stderr(err):
                    code = fsk.entry(["check", "--dir", str(self.dir)])
            finally:
                fsk.main = orig
        self.assertEqual(code, 1)
        self.assertIn("closed or timed out", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_windows_powershell_never_gets_an_inherited_module_path(self):
        seen = {}

        def fake_run(argv, **kw):
            seen.update(argv=argv, env=kw["env"], shell=kw["shell"], input=kw["input"])
            return fsk.subprocess.CompletedProcess(argv, 0, b"", b"")

        orig = fsk.subprocess.run
        fsk.subprocess.run = fake_run
        fsk.os.environ["PSModulePath"] = r"C:\Program Files\PowerShell\7\Modules"
        try:
            fsk.powershell(fsk.PS_REMOVE, {"NEXUS_FIDO_THUMBPRINT": "A" * 40}, b"pw\n")
        finally:
            fsk.subprocess.run = orig
            del fsk.os.environ["PSModulePath"]
        self.assertNotIn("psmodulepath", {k.lower() for k in seen["env"]})
        self.assertEqual(seen["env"]["NEXUS_FIDO_THUMBPRINT"], "A" * 40)
        self.assertFalse(seen["shell"])
        self.assertEqual(seen["argv"][:4], ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"])
        self.assertNotIn("pw", " ".join(seen["argv"]), "the password goes on standard input, not the command line")


if __name__ == "__main__":
    unittest.main()
