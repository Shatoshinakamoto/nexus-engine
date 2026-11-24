"""Independent minisign check of a Tauri update signature (throwaway key test only).
Usage: python3 -I minisign_check.py <pubkey.pub> <file> <file.sig>
Prints the result of: good file, tampered file, tampered trusted comment (version). Exit 0 only if all three behave."""
import base64, hashlib, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
pub_b64, path, sig_path = sys.argv[1:4]
pub_lines = base64.b64decode(open(pub_b64).read().strip()).decode().splitlines()
pk = base64.b64decode(pub_lines[1]); assert pk[:2] == b"Ed"
key = Ed25519PublicKey.from_public_bytes(pk[10:42])
sig_lines = base64.b64decode(open(sig_path).read().strip()).decode().splitlines()
sig = base64.b64decode(sig_lines[1]); alg, keyid, s = sig[:2], sig[2:10], sig[10:]
assert keyid == pk[2:10], "key id differs"
trusted = sig_lines[2][len("trusted comment: "):].encode()
gsig = base64.b64decode(sig_lines[3])
data = open(path, "rb").read()
def ok(d, t):
    msg = hashlib.blake2b(d, digest_size=64).digest() if alg == b"ED" else d
    try:
        key.verify(s, msg); key.verify(gsig, s + t); return True
    except InvalidSignature:
        return False
good = ok(data, trusted)
bad_file = ok(data[:-1] + bytes([data[-1] ^ 1]), trusted)
bad_version = ok(data, trusted.replace(b"version:0.1.0", b"version:9.9.9"))
print(f"alg={alg.decode()} trusted={trusted.decode()!r}")
print(f"genuine package verifies: {good}; tampered package verifies: {bad_file}; altered version verifies: {bad_version}")
sys.exit(0 if good and not bad_file and not bad_version else 1)
