#!/usr/bin/env python3
# =============================================================================
# File: tests/test_registry_attestations.py
# Purpose: Unit and cryptographic round-trip tests for
#          `scripts/verify-registry-attestations.py` (`N9` community registry
#          attestation and trust-tier gate).
# Security Controls:
#   - CWE-345 / NIST SP 800-53 SI-7: Verifies real OpenSSH Ed25519 detached
#     signature signing, verification, tamper rejection, and wrong-principal
#     rejection.
#   - CWE-436, CWE-451, CWE-78, CWE-798, NIST CM-5: Verifies duplicate JSON
#     keys, Trojan-Source bidi Unicode, shell metacharacters, secret tokens,
#     and `auto_enable: true` bypasses all fail closed.
# Dependencies: Python 3.9+ `unittest`, `tempfile`, `subprocess`, `shutil`.
# =============================================================================

from __future__ import annotations

import importlib.util
import json
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "verify-registry-attestations.py"


def _load_verifier_module():
    spec = importlib.util.spec_from_file_location("verify_registry_attestations", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


VERIFIER = _load_verifier_module()


class RegistryAttestationsTest(unittest.TestCase):
    def _copy_registry(self, tmp_dir: pathlib.Path) -> pathlib.Path:
        reg = tmp_dir / "registry"
        reg.mkdir(parents=True, exist_ok=True)
        for name in (
            "mcp-toolkits.json",
            "community-quorums.json",
            "REGISTRY_MANIFEST.json",
        ):
            shutil.copy2(REPO_ROOT / "registry" / name, reg / name)
        return reg

    def test_committed_registry_manifest_passes_check(self) -> None:
        rc = VERIFIER.main(["--check", "--registry-dir", str(REPO_ROOT / "registry")])
        self.assertEqual(rc, 0)

    def test_openssh_ed25519_sign_verify_and_tamper_rejection(self) -> None:
        ssh_keygen = shutil.which("ssh-keygen")
        if not ssh_keygen:
            self.skipTest("ssh-keygen not installed")

        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            reg = self._copy_registry(tmp)
            key_path = tmp / "maintainer_ed25519"
            subprocess.run(
                [
                    ssh_keygen,
                    "-q",
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-C",
                    "release@nexusengine.dev",
                    "-f",
                    str(key_path),
                ],
                check=True,
            )
            pub_line = pathlib.Path(f"{key_path}.pub").read_text(encoding="utf-8").strip()
            pub_parts = pub_line.split()
            allowed_signers = tmp / "allowed_signers"
            allowed_signers.write_text(
                f"release@nexusengine.dev namespaces=\"nexus-registry-v1\" {pub_parts[0]} {pub_parts[1]}\n",
                encoding="utf-8",
            )

            # 1. Sign and verify succeeds.
            rc_sign = VERIFIER.main(
                [
                    "--registry-dir",
                    str(reg),
                    "--sign-ssh-key",
                    str(key_path),
                    "--verify-ssh-sig",
                    str(reg / "REGISTRY_MANIFEST.json.sig"),
                    "--allowed-signers",
                    str(allowed_signers),
                    "--signer-id",
                    "release@nexusengine.dev",
                ]
            )
            self.assertEqual(rc_sign, 0)

            # 2. Wrong signer principal fails closed.
            rc_wrong_signer = VERIFIER.main(
                [
                    "--registry-dir",
                    str(reg),
                    "--verify-ssh-sig",
                    str(reg / "REGISTRY_MANIFEST.json.sig"),
                    "--allowed-signers",
                    str(allowed_signers),
                    "--signer-id",
                    "impostor@nexusengine.dev",
                ]
            )
            self.assertEqual(rc_wrong_signer, 1)

            # 3. Single-byte mutation in community-quorums.json fails manifest digest check.
            cq_path = reg / "community-quorums.json"
            cq_text = cq_path.read_text(encoding="utf-8").replace("0.67", "0.66", 1)
            cq_path.write_text(cq_text, encoding="utf-8")
            rc_tampered_catalog = VERIFIER.main(["--check", "--registry-dir", str(reg)])
            self.assertEqual(rc_tampered_catalog, 1)

    def test_rejects_auto_enable_shell_meta_secrets_duplicate_keys_and_bidi(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)

            # 1. auto_enable=True on community quorum fails closed.
            reg = self._copy_registry(tmp / "case1")
            cq_obj = json.loads((reg / "community-quorums.json").read_text(encoding="utf-8"))
            cq_obj["quorums"][-1]["auto_enable"] = True
            (reg / "community-quorums.json").write_text(
                json.dumps(cq_obj, indent=2), encoding="utf-8"
            )
            self.assertEqual(
                VERIFIER.main(["--write-manifest", "--registry-dir", str(reg)]), 1
            )

            # 2. Shell metacharacter in toolkit args fails closed (CWE-78).
            reg2 = self._copy_registry(tmp / "case2")
            tk_obj = json.loads((reg2 / "mcp-toolkits.json").read_text(encoding="utf-8"))
            tk_obj["toolkits"][0]["args"].append("; whoami")
            (reg2 / "mcp-toolkits.json").write_text(
                json.dumps(tk_obj, indent=2), encoding="utf-8"
            )
            self.assertEqual(
                VERIFIER.main(["--write-manifest", "--registry-dir", str(reg2)]), 1
            )

            # 3. Embedded credential token fails closed (CWE-798; assembled dynamically).
            reg3 = self._copy_registry(tmp / "case3")
            tk_obj3 = json.loads((reg3 / "mcp-toolkits.json").read_text(encoding="utf-8"))
            synthetic_tok = "ghp_" + ("A1b2C3d4" * 4)
            tk_obj3["toolkits"][0]["description"] = f"leaked {synthetic_tok}"
            (reg3 / "mcp-toolkits.json").write_text(
                json.dumps(tk_obj3, indent=2), encoding="utf-8"
            )
            self.assertEqual(
                VERIFIER.main(["--write-manifest", "--registry-dir", str(reg3)]), 1
            )

            # 4. Duplicate JSON key fails closed (CWE-436).
            reg4 = self._copy_registry(tmp / "case4")
            (reg4 / "community-quorums.json").write_text(
                '{"schema_version":"1.0","schema_version":"2.0","quorums":[]}\n',
                encoding="utf-8",
            )
            self.assertEqual(
                VERIFIER.main(["--write-manifest", "--registry-dir", str(reg4)]), 1
            )

            # 5. Trojan-Source bidi override U+202E fails closed (CWE-451).
            reg5 = self._copy_registry(tmp / "case5")
            raw_txt = (reg5 / "community-quorums.json").read_text(encoding="utf-8")
            (reg5 / "community-quorums.json").write_text(
                raw_txt.replace("NEXUS Core", "NEXUS \u202eCore", 1),
                encoding="utf-8",
            )
            self.assertEqual(
                VERIFIER.main(["--write-manifest", "--registry-dir", str(reg5)]), 1
            )


if __name__ == "__main__":
    unittest.main()
