# `scripts/verify-registry-attestations.py` - cryptographic attestation & policy gate for public registries

**Purpose.** Verifies (`--check`) or regenerates (`--write-manifest`) [`registry/REGISTRY_MANIFEST.json`](../../registry/REGISTRY_MANIFEST.json) for [`registry/mcp-toolkits.json`](../../registry/mcp-toolkits.json) and [`registry/community-quorums.json`](../../registry/community-quorums.json), and optionally signs or verifies detached OpenSSH Ed25519 / FIDO2 (`ed25519-sk`) cryptographic signatures (`N9` community ecosystem hardening in [`docs/roadmap/NXLLM-ROADMAP.md`](../roadmap/NXLLM-ROADMAP.md) §6).

**Synopsis.**

```text
python3 -I scripts/verify-registry-attestations.py [--registry-dir DIR] [--check | --write-manifest]
python3 -I scripts/verify-registry-attestations.py --sign-ssh-key PRIVKEY
python3 -I scripts/verify-registry-attestations.py --verify-ssh-sig SIGFILE --allowed-signers FILE --signer-id PRINCIPAL
```

**Privileges.** Ordinary non-root user. Performs local file reads (`--check`), deterministic local manifest writes (`--write-manifest`), and optional `ssh-keygen -Y` subprocess calls without network access.

## What it checks

| Check | Fails when |
|---|---|
| Duplicate JSON keys (`CWE-436`) | Any JSON object in `mcp-toolkits.json`, `community-quorums.json`, or `REGISTRY_MANIFEST.json` repeats a key at any nesting level. |
| Trojan-Source hidden Unicode (`CWE-451`) | Any registry file contains zero-width or bidirectional override characters (`U+200B..U+200D`, `U+2060`, `U+FEFF`, `U+202A..U+202E`, `U+2066..U+2069`). |
| Embedded secrets (`CWE-798`) | Any registry file matches GitHub PAT (`ghp_*`, `github_pat_*`), OpenAI/Anthropic (`sk-*`), AWS (`AKIA*`), or PEM private-key patterns. |
| Shell metacharacters (`CWE-78`) | Any toolkit `command` or `args` entry contains `;`, `&`, `\|`, `` ` ``, `$`, `>`, `<`, CR, LF, or NUL. |
| Operator review gate (`NIST CM-5`) | Any toolkit or community quorum sets `auto_enable: true` or `auto_enable_allowed: true`, or mixes `is_builtin` and `is_community`. |
| SHA-256 & canonical digest match (`CWE-345`) | Either catalog's raw SHA-256, canonical JSON SHA-256, or per-entry `canonical_sha256` differs from `REGISTRY_MANIFEST.json`. |
| Detached OpenSSH signature (`--verify-ssh-sig`) | `ssh-keygen -Y verify` rejects the signature for namespace `nexus-registry-v1` or the expected `--signer-id` principal. |

## Arguments and options

| Argument or option | Type, default | What it does |
|---|---|---|
| `--registry-dir DIR` | path, default `<repo>/registry` | Registry folder containing `mcp-toolkits.json`, `community-quorums.json`, and `REGISTRY_MANIFEST.json`. |
| `--check` | flag, default mode | Verifies `REGISTRY_MANIFEST.json` byte-for-byte against the catalogs without writing. |
| `--write-manifest` | flag, off | Recomputes and writes `REGISTRY_MANIFEST.json` after all policy checks pass. |
| `--sign-ssh-key PRIVKEY` | path, optional | Signs `REGISTRY_MANIFEST.json` with `ssh-keygen -Y sign -n nexus-registry-v1`, writing `REGISTRY_MANIFEST.json.sig`. |
| `--verify-ssh-sig SIGFILE` | path, optional | Verifies a detached `.sig` file against `REGISTRY_MANIFEST.json` (requires `--allowed-signers` and `--signer-id`). |
| `--allowed-signers FILE` | path, optional | OpenSSH `allowed_signers` file mapping trusted maintainer principals to `ed25519` / `ed25519-sk` public keys. |
| `--signer-id PRINCIPAL` | string, optional | Expected signer identity (for example `release@nexusengine.dev`). |

## Output and exit codes

| Exit code | Meaning |
|---|---|
| `0` | All catalog policy checks, SHA-256 digests, and requested SSH signature operations succeeded (`OK toolkits=<N> quorums=<M>`). |
| `1` | Policy violation, digest mismatch, or invalid/mismatched detached SSH signature (`FAIL :: <reason>`). |
| `2` | CLI usage error (mutually exclusive flags or missing `--allowed-signers` / `--signer-id`). |

## How it is secure

- **Isolated Python startup (`CWE-427`)**: Designed to run under `python3 -I` with Python's standard library only.
- **No shell execution (`CWE-78`)**: Invokes `ssh-keygen` via fixed argument lists (`shell=False`) and rejects shell metacharacters in `--signer-id` and catalog commands.
- **Domain-separated signatures (`CWE-345`)**: Binds OpenSSH signatures to `-n nexus-registry-v1` so signatures from Git commits or other namespaces cannot be replayed.

## Examples

```sh
# Verify committed registry digests and trust-tier invariants
python3 -I scripts/verify-registry-attestations.py --check

# Regenerate REGISTRY_MANIFEST.json after an approved catalog update
python3 -I scripts/verify-registry-attestations.py --write-manifest

# Run unit and Ed25519 round-trip tests
python3 -I tests/test_registry_attestations.py -v
```

## Related

- [`../files/registry-manifest.md`](../files/registry-manifest.md): schema and trust rules of `registry/REGISTRY_MANIFEST.json`.
- [`../../registry/README.md`](../../registry/README.md): overview of the public MCP toolkits and community quorums catalog.
