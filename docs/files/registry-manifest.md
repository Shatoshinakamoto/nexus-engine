# Public Registry Attestation Manifest (`registry/REGISTRY_MANIFEST.json`)

**What this is.** [`registry/REGISTRY_MANIFEST.json`](../../registry/REGISTRY_MANIFEST.json) is the deterministic cryptographic integrity and trust-tier manifest covering [`registry/mcp-toolkits.json`](../../registry/mcp-toolkits.json) and [`registry/community-quorums.json`](../../registry/community-quorums.json). It is generated and verified by [`scripts/verify-registry-attestations.py`](../commands/verify-registry-attestations.md) (`N9` community ecosystem hardening in [`docs/roadmap/NXLLM-ROADMAP.md`](../roadmap/NXLLM-ROADMAP.md) §6).

**Why it exists.** Third-party MCP toolkits and community multi-slice quorums are contributed through pull requests and synced from `raw.githubusercontent.com`. Before any catalog update merges—or when operators verify a release snapshot with a detached OpenSSH Ed25519 / FIDO2 (`ed25519-sk`) signature—`REGISTRY_MANIFEST.json` binds every catalog file and individual entry ID to its exact SHA-256 digest, trust tier, and non-auto-enable policy (`community_auto_enable_allowed: false`).

## Schema Overview

| Field | Type | Description |
|---|---|---|
| `schema_version` | string (`"1.0"`) | Manifest format version. |
| `signature_namespace` | string (`"nexus-registry-v1"`) | Required OpenSSH `-Y sign` / `-Y verify` domain-separation namespace. |
| `policy.community_auto_enable_allowed` | boolean (`false`) | Hard invariant: community quorums and public MCP toolkits never auto-enable without explicit operator action. |
| `policy.operator_review_required_for_community_entries` | boolean (`true`) | Requires human review before enabling community-contributed items. |
| `policy.allowed_signature_schemes` | array of strings | `["openssh-ed25519", "openssh-ed25519-sk"]`. |
| `catalogs.<file>.raw_sha256` | 64-hex string | SHA-256 over the exact LF-normalized UTF-8 bytes on disk. |
| `catalogs.<file>.canonical_sha256` | 64-hex string | SHA-256 over sorted-key canonical JSON (`separators=(",", ":")`). |
| `catalogs.<file>.entry_count` | integer | Number of validated entries (`20` toolkits, `8` quorums as of `2026-11-25`). |
| `catalogs.<file>.entries[]` | array of objects | Per-entry `id`, `trust_tier` (`core_builtin`, `community_reviewed_opt_in`, or `curated_catalog_requires_operator_enable`), `auto_enable_allowed` (`false`), and `canonical_sha256`. |

## How to change it

1. Edit or merge approved entries into `registry/mcp-toolkits.json` or `registry/community-quorums.json` via `node scripts/generate-registry.mjs --merge <pack.json> && node scripts/generate-registry.mjs --check`.
2. Regenerate the manifest with `python3 -I scripts/verify-registry-attestations.py --write-manifest`.
3. Optionally attach a maintainer signature (`REGISTRY_MANIFEST.json.sig`) with `--sign-ssh-key` using an Ed25519 or FIDO2 `ed25519-sk` key.
4. Run `python3 -I scripts/verify-registry-attestations.py --check` and `python3 -I tests/test_registry_attestations.py -v` before committing.

## Risks and boundaries

- **Integrity and review gate, not sandboxed execution**: Passing `REGISTRY_MANIFEST.json` proves the JSON catalog matches reviewed bytes and contains no shell metacharacters or leaked tokens; running a third-party `npx`, `uvx`, or `docker` MCP server still executes external code under the operator's configured MCP Gateway policy.
- **Line endings on Windows**: `.gitattributes` pins `registry/mcp-toolkits.json`, `registry/community-quorums.json`, and `registry/REGISTRY_MANIFEST.json` to `text eol=lf` ([`gitattributes.md`](./gitattributes.md)) so `raw_sha256` matches across Windows, macOS, and Linux checkouts.
