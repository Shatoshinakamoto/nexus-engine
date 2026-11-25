#!/usr/bin/env python3
# =============================================================================
# File: scripts/verify-registry-attestations.py
# Purpose: Deterministic SHA-256 / canonical-JSON attestation manifest builder,
#          trust-tier policy verifier, and detached OpenSSH Ed25519/FIDO2
#          signature gate (`N9` community ecosystem hardening in
#          `docs/roadmap/NXLLM-ROADMAP.md` §6) for `registry/mcp-toolkits.json`
#          and `registry/community-quorums.json`.
# Inputs:
#   - Repository root or `--registry-dir <dir>` containing
#     `mcp-toolkits.json`, `community-quorums.json`, and `REGISTRY_MANIFEST.json`.
#   - Optional `--write-manifest` to regenerate `REGISTRY_MANIFEST.json`.
#   - Optional `--sign-ssh-key <privkey>` / `--verify-ssh-sig <sigfile>` +
#     `--allowed-signers <file>` + `--signer-id <principal>` for detached
#     `ssh-keygen -Y` cryptographic signing and verification.
# Outputs:
#   - Deterministic `REGISTRY_MANIFEST.json` (`--write-manifest`) or human-readable
#     `OK` / `FAIL` verification report; exit code `0` on pass, `1` on policy or
#     digest/signature failure, `2` on usage error.
# Trust Boundaries:
#   - Community-contributed JSON PRs touching `registry/mcp-toolkits.json` or
#     `registry/community-quorums.json`, plus detached `.sig` signature files.
# Security Controls:
#   - CWE-345 / NIST SP 800-53 SI-7 (Software & Information Integrity): Verifies
#     both raw file SHA-256 and canonical JSON SHA-256 digests plus per-entry
#     digests and optional OpenSSH `nexus-registry-v1` detached signatures.
#   - CWE-436 (Interpretation Conflict): Rejects duplicate JSON object keys at
#     every nesting depth via custom `object_pairs_hook`.
#   - CWE-451 (Trojan Source): Rejects zero-width and bidirectional Unicode
#     control characters across all registry JSON files.
#   - CWE-78 (OS Command Injection): Rejects shell metacharacters in toolkit
#     commands and invokes `ssh-keygen` strictly with `shell=False` argument lists.
#   - CWE-798 (Hardcoded Credentials): Rejects embedded API key / token patterns.
#   - NIST SP 800-53 CM-5 / AC-6: Enforces `auto_enable_allowed == False` on all
#     community quorums and MCP toolkits so third-party configs never auto-enable
#     without explicit operator review.
# Dependencies: Python 3.9+ standard library (`hashlib`, `json`, `re`, `subprocess`);
#               system `ssh-keygen` only when `--sign-ssh-key` or `--verify-ssh-sig` is used.
# =============================================================================

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Tuple

MANIFEST_SCHEMA_VERSION = "1.0"
SSH_SIGNATURE_NAMESPACE = "nexus-registry-v1"

ALLOWED_RUNTIMES = {
    "npx",
    "uvx",
    "uv",
    "npm",
    "python",
    "node",
    "docker",
    "go",
    "rust",
    "binary",
}
ALLOWED_SIDE_EFFECTS = {"readonly", "write", "destructive"}
ALLOWED_VOTING_RULES = {
    "majority",
    "supermajority",
    "unanimous",
    "weighted_consensus",
    "arbiter_veto",
    "parallel_sweep",
}

# SECURITY (CWE-451): Disallow Trojan Source / zero-width / bidi override codepoints.
TROJAN_UNICODE_CP = {
    0x200B,
    0x200C,
    0x200D,
    0x2060,
    0xFEFF,
    0x202A,
    0x202B,
    0x202C,
    0x202D,
    0x202E,
    0x2066,
    0x2067,
    0x2068,
    0x2069,
}

# SECURITY (CWE-798): High-signal embedded secret token prefixes prohibited in public catalogs.
SECRET_PATTERNS = [
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]

# SECURITY (CWE-78): Disallow shell command-chaining metacharacters in executable names/args.
SHELL_META_RE = re.compile(r"[;&|`$><\r\n\x00]")
SAFE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


class RegistryVerificationError(Exception):
    """Raised when any registry integrity, policy, or signature check fails."""


def _no_duplicate_keys_hook(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    # SECURITY (CWE-436): Refuse duplicate keys at every JSON object level.
    seen: Dict[str, Any] = {}
    for k, v in pairs:
        if k in seen:
            raise RegistryVerificationError(f"duplicate JSON object key {k!r}")
        seen[k] = v
    return seen


def _check_no_trojan_unicode(label: str, text: str) -> None:
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp in TROJAN_UNICODE_CP:
            raise RegistryVerificationError(
                f"{label} contains forbidden hidden/bidi Unicode U+{cp:04X} at char offset {idx}"
            )


def _check_no_embedded_secrets(label: str, text: str) -> None:
    for pat in SECRET_PATTERNS:
        if pat.search(text):
            raise RegistryVerificationError(
                f"{label} matched prohibited credential/private-key pattern {pat.pattern!r}"
            )


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_strict_json(path: pathlib.Path) -> Tuple[bytes, Any]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise RegistryVerificationError(f"cannot read {path.name}: {exc}") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RegistryVerificationError(f"{path.name} is not valid UTF-8: {exc}") from exc

    _check_no_trojan_unicode(path.name, text)
    _check_no_embedded_secrets(path.name, text)
    try:
        parsed = json.loads(text, object_pairs_hook=_no_duplicate_keys_hook)
    except json.JSONDecodeError as exc:
        raise RegistryVerificationError(f"{path.name} invalid JSON: {exc}") from exc
    return raw, parsed


def validate_toolkits_catalog(data: Any) -> List[Dict[str, Any]]:
    if not isinstance(data, dict):
        raise RegistryVerificationError("mcp-toolkits.json root must be an object")
    toolkits = data.get("toolkits")
    if not isinstance(toolkits, list) or not toolkits:
        raise RegistryVerificationError("mcp-toolkits.json 'toolkits' must be a non-empty list")

    seen_ids = set()
    entries: List[Dict[str, Any]] = []
    for item in toolkits:
        if not isinstance(item, dict):
            raise RegistryVerificationError("each toolkit entry must be an object")
        tid = item.get("id")
        if not isinstance(tid, str) or not SAFE_ID_RE.match(tid):
            raise RegistryVerificationError(f"invalid toolkit id {tid!r}")
        if tid in seen_ids:
            raise RegistryVerificationError(f"duplicate toolkit id {tid!r}")
        seen_ids.add(tid)

        # SECURITY: Community/public toolkits may never declare auto_enable=True without operator consent.
        if item.get("auto_enable") is True or item.get("auto_enable_allowed") is True:
            raise RegistryVerificationError(
                f"toolkit {tid!r} sets auto_enable; operator review is mandatory"
            )

        runtime = item.get("runtime")
        if runtime not in ALLOWED_RUNTIMES:
            raise RegistryVerificationError(f"toolkit {tid!r} has disallowed runtime {runtime!r}")
        side_effect = item.get("default_side_effect_level")
        if side_effect not in ALLOWED_SIDE_EFFECTS:
            raise RegistryVerificationError(
                f"toolkit {tid!r} has invalid default_side_effect_level {side_effect!r}"
            )

        cmd = item.get("command")
        if not isinstance(cmd, str) or not cmd.strip() or SHELL_META_RE.search(cmd):
            raise RegistryVerificationError(
                f"toolkit {tid!r} has empty or shell-metacharacter command {cmd!r}"
            )
        args = item.get("args")
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise RegistryVerificationError(f"toolkit {tid!r} 'args' must be a string list")
        for arg in args:
            if SHELL_META_RE.search(arg):
                raise RegistryVerificationError(
                    f"toolkit {tid!r} arg {arg!r} contains forbidden shell metacharacters"
                )

        entries.append(
            {
                "id": tid,
                "runtime": runtime,
                "default_side_effect_level": side_effect,
                "trust_tier": "curated_catalog_requires_operator_enable",
                "auto_enable_allowed": False,
                "canonical_sha256": sha256_hex(canonical_json_bytes(item)),
            }
        )
    return entries


def validate_quorums_catalog(data: Any) -> List[Dict[str, Any]]:
    if not isinstance(data, dict):
        raise RegistryVerificationError("community-quorums.json root must be an object")
    quorums = data.get("quorums")
    if not isinstance(quorums, list) or not quorums:
        raise RegistryVerificationError(
            "community-quorums.json 'quorums' must be a non-empty list"
        )

    seen_ids = set()
    entries: List[Dict[str, Any]] = []
    for q in quorums:
        if not isinstance(q, dict):
            raise RegistryVerificationError("each quorum entry must be an object")
        qid = q.get("id")
        if not isinstance(qid, str) or not SAFE_ID_RE.match(qid):
            raise RegistryVerificationError(f"invalid quorum id {qid!r}")
        if qid in seen_ids:
            raise RegistryVerificationError(f"duplicate quorum id {qid!r}")
        seen_ids.add(qid)

        if q.get("auto_enable") is True or q.get("auto_enable_allowed") is True:
            raise RegistryVerificationError(
                f"quorum {qid!r} sets auto_enable; third-party quorums require operator review"
            )

        is_builtin = bool(q.get("is_builtin", False))
        is_community = bool(q.get("is_community", False))
        if is_builtin and is_community:
            raise RegistryVerificationError(
                f"quorum {qid!r} cannot set both is_builtin=true and is_community=true"
            )
        if not is_builtin and not is_community:
            raise RegistryVerificationError(
                f"quorum {qid!r} must declare either is_builtin=true or is_community=true"
            )

        rule = q.get("voting_rule")
        if rule not in ALLOWED_VOTING_RULES:
            raise RegistryVerificationError(f"quorum {qid!r} has unknown voting_rule {rule!r}")

        threshold = q.get("pass_threshold")
        if not isinstance(threshold, (int, float)) or not (0.0 < float(threshold) <= 1.0):
            raise RegistryVerificationError(
                f"quorum {qid!r} pass_threshold must be in (0.0, 1.0]"
            )

        members = q.get("members")
        if not isinstance(members, list) or not (1 <= len(members) <= 16):
            raise RegistryVerificationError(f"quorum {qid!r} must have 1..=16 members")

        author = q.get("author")
        if not isinstance(author, str) or not author.strip():
            raise RegistryVerificationError(f"quorum {qid!r} must have a non-empty author")

        trust_tier = "core_builtin" if is_builtin else "community_reviewed_opt_in"
        entries.append(
            {
                "id": qid,
                "author": author.strip(),
                "voting_rule": rule,
                "member_count": len(members),
                "trust_tier": trust_tier,
                "auto_enable_allowed": False,
                "canonical_sha256": sha256_hex(canonical_json_bytes(q)),
            }
        )
    return entries


def build_expected_manifest(registry_dir: pathlib.Path) -> Dict[str, Any]:
    tk_path = registry_dir / "mcp-toolkits.json"
    cq_path = registry_dir / "community-quorums.json"

    tk_raw, tk_json = load_strict_json(tk_path)
    cq_raw, cq_json = load_strict_json(cq_path)

    tk_entries = validate_toolkits_catalog(tk_json)
    cq_entries = validate_quorums_catalog(cq_json)

    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "signature_namespace": SSH_SIGNATURE_NAMESPACE,
        "policy": {
            "community_auto_enable_allowed": False,
            "operator_review_required_for_community_entries": True,
            "allowed_signature_schemes": ["openssh-ed25519", "openssh-ed25519-sk"],
        },
        "catalogs": {
            "mcp-toolkits.json": {
                "raw_sha256": sha256_hex(tk_raw),
                "canonical_sha256": sha256_hex(canonical_json_bytes(tk_json)),
                "entry_count": len(tk_entries),
                "entries": tk_entries,
            },
            "community-quorums.json": {
                "raw_sha256": sha256_hex(cq_raw),
                "canonical_sha256": sha256_hex(canonical_json_bytes(cq_json)),
                "entry_count": len(cq_entries),
                "entries": cq_entries,
            },
        },
    }


def render_manifest_bytes(manifest: Dict[str, Any]) -> bytes:
    return (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def verify_manifest_on_disk(registry_dir: pathlib.Path) -> Dict[str, Any]:
    manifest_path = registry_dir / "REGISTRY_MANIFEST.json"
    if not manifest_path.is_file():
        raise RegistryVerificationError(
            f"missing {manifest_path.name} in {registry_dir}"
        )
    raw_on_disk, parsed_on_disk = load_strict_json(manifest_path)
    expected = build_expected_manifest(registry_dir)
    expected_bytes = render_manifest_bytes(expected)

    if parsed_on_disk != expected or raw_on_disk != expected_bytes:
        raise RegistryVerificationError(
            "REGISTRY_MANIFEST.json is out of date or tampered; regenerate with "
            "`python3 -I scripts/verify-registry-attestations.py --write-manifest` after review"
        )
    return expected


def _resolve_ssh_keygen() -> str:
    exe = shutil.which("ssh-keygen")
    if not exe:
        raise RegistryVerificationError("ssh-keygen executable not found on PATH")
    return exe


def sign_manifest_ssh(
    manifest_path: pathlib.Path,
    private_key_path: pathlib.Path,
) -> pathlib.Path:
    exe = _resolve_ssh_keygen()
    # SECURITY (CWE-78): Fixed argument array without shell interpolation.
    proc = subprocess.run(
        [
            exe,
            "-Y",
            "sign",
            "-f",
            str(private_key_path),
            "-n",
            SSH_SIGNATURE_NAMESPACE,
            str(manifest_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RegistryVerificationError(
            f"ssh-keygen -Y sign failed (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    sig_path = pathlib.Path(f"{manifest_path}.sig")
    if not sig_path.is_file():
        raise RegistryVerificationError("ssh-keygen did not produce expected .sig file")
    return sig_path


def verify_manifest_ssh_signature(
    manifest_path: pathlib.Path,
    signature_path: pathlib.Path,
    allowed_signers_path: pathlib.Path,
    signer_identity: str,
) -> None:
    if not signer_identity.strip() or SHELL_META_RE.search(signer_identity):
        raise RegistryVerificationError("invalid --signer-id")
    if not signature_path.is_file():
        raise RegistryVerificationError(f"signature file not found: {signature_path}")
    if not allowed_signers_path.is_file():
        raise RegistryVerificationError(
            f"allowed_signers file not found: {allowed_signers_path}"
        )

    exe = _resolve_ssh_keygen()
    manifest_bytes = manifest_path.read_bytes()
    # SECURITY (CWE-78, CWE-345): Pass manifest bytes over stdin to `ssh-keygen -Y verify`
    # with explicit namespace and signer identity; no shell invoked.
    proc = subprocess.run(
        [
            exe,
            "-Y",
            "verify",
            "-f",
            str(allowed_signers_path),
            "-I",
            signer_identity.strip(),
            "-n",
            SSH_SIGNATURE_NAMESPACE,
            "-s",
            str(signature_path),
        ],
        input=manifest_bytes,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RegistryVerificationError(
            f"detached SSH signature verification failed: {stderr}"
        )


def parse_args(argv: List[str]) -> argparse.Namespace:
    repo_default = pathlib.Path(__file__).resolve().parent.parent / "registry"
    p = argparse.ArgumentParser(
        description="Verify or generate NEXUS registry SHA-256 & OpenSSH attestations."
    )
    p.add_argument(
        "--registry-dir",
        type=pathlib.Path,
        default=repo_default,
        help="Path to registry folder (default: <repo>/registry).",
    )
    p.add_argument(
        "--check",
        action="store_true",
        help="Verify REGISTRY_MANIFEST.json against catalog files (default mode).",
    )
    p.add_argument(
        "--write-manifest",
        action="store_true",
        help="Deterministically write REGISTRY_MANIFEST.json after policy validation.",
    )
    p.add_argument(
        "--sign-ssh-key",
        type=pathlib.Path,
        default=None,
        help="Optional OpenSSH private key path to create REGISTRY_MANIFEST.json.sig.",
    )
    p.add_argument(
        "--verify-ssh-sig",
        type=pathlib.Path,
        default=None,
        help="Optional detached .sig file to verify against REGISTRY_MANIFEST.json.",
    )
    p.add_argument(
        "--allowed-signers",
        type=pathlib.Path,
        default=None,
        help="OpenSSH allowed_signers file required with --verify-ssh-sig.",
    )
    p.add_argument(
        "--signer-id",
        type=str,
        default=None,
        help="Expected signer principal identity required with --verify-ssh-sig.",
    )
    return p.parse_args(argv)


def main(argv: List[str] | None = None) -> int:
    try:
        args = parse_args(sys.argv[1:] if argv is None else argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if args.check and args.write_manifest:
        print("FAIL :: cannot combine --check and --write-manifest", file=sys.stderr)
        return 2
    if args.verify_ssh_sig and (not args.allowed_signers or not args.signer_id):
        print(
            "FAIL :: --verify-ssh-sig requires both --allowed-signers and --signer-id",
            file=sys.stderr,
        )
        return 2

    reg_dir = args.registry_dir.resolve()
    manifest_path = reg_dir / "REGISTRY_MANIFEST.json"

    try:
        if args.write_manifest:
            manifest = build_expected_manifest(reg_dir)
            manifest_path.write_bytes(render_manifest_bytes(manifest))
        else:
            manifest = verify_manifest_on_disk(reg_dir)

        if args.sign_ssh_key is not None:
            sig_path = sign_manifest_ssh(manifest_path, args.sign_ssh_key.resolve())
            print(f"SIGNED {sig_path.name}")

        if args.verify_ssh_sig is not None:
            verify_manifest_ssh_signature(
                manifest_path=manifest_path,
                signature_path=args.verify_ssh_sig.resolve(),
                allowed_signers_path=args.allowed_signers.resolve(),
                signer_identity=args.signer_id,
            )

        tk_count = manifest["catalogs"]["mcp-toolkits.json"]["entry_count"]
        cq_count = manifest["catalogs"]["community-quorums.json"]["entry_count"]
        print(f"OK toolkits={tk_count} quorums={cq_count}")
        return 0
    except RegistryVerificationError as exc:
        print(f"FAIL :: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
