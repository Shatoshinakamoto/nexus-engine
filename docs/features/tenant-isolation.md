# Multi-tenant namespace and key isolation (fourth mode "tenant" quality)

Added 2026-12-08. Code: `crates/nexus-runtime/src/tenancy.rs`. Shared by every fourth mode domain's
"Multi-Tenant Namespace & Hardware Key Isolation Boundary" profile rows.

## 1. Overview
Everything a subsystem stores for a caller (cache keys, fast weights, cursors, topic state) is scoped by
`(tenant_id, workspace_id)`. One tenant can neither read, collide with nor guess another tenant's entries.

## 2. How it works
- `RootKey`: 32 bytes from the OS CSPRNG, stored owner-only (`load_or_create`), Debug redacted.
- `ScopeKeys::derive(root, scope)`: two HMAC-SHA256 keys per scope (naming and sealing), length-prefixed labels.
- `namespaced(key)`: `t:` + hex HMAC of the logical key, so the same logical key differs per scope.
- `seal` / `open`: AES-256-GCM (ring), fresh random nonce, the scope as associated data: a blob moved to another
  scope or changed by one byte fails to open.
- `TenantVault`: put/get through `ScopeKeys`; cross-scope reads return nothing.

## 3. How it is secure
CWE-639 / NIST AC-4 (cross-scope reads impossible by construction and by AEAD binding), NIST SC-12/SC-13
(HMAC-SHA256 KDF, AES-256-GCM; FIPS 140-3 approved algorithms, implementation not FIPS-validated), CWE-330 (OS
CSPRNG), CWE-732 (0600 key file), CWE-20 (ids `[a-z0-9_-]{1,64}`), CWE-400 (16 MiB values, 2^20 entries),
CWE-532 (keys never printed).

## 4. How to use it
```rust
use nexus_runtime::tenancy::*;
let root = RootKey::load_or_create(&data_dir.join("tenancy.key"))?;
let keys = ScopeKeys::derive(&root, &TenantScope::new("acme", "ws-1")?);
let mut vault = TenantVault::new();
vault.put(&keys, "fast-weights/layer3", &bytes)?;
```

## 5. Dependencies
`hmac` 0.12, `sha2`, `ring` (AES-GCM), `getrandom` 0.2: all already runtime dependencies.

## 6. Limitations and known risks
- "Hardware key": the root key is a protected file today. Sealing it in a TPM (Windows: TPM-backed CNG key; Linux:
  tpm2) is PC check FM-PC-XI-11.
- Routes do not yet read a tenant header; callers pass the scope explicitly.

## 7. Troubleshooting
- "tenant and workspace ids must match": use lower-case letters, digits, `_` or `-`.
- "sealed value does not belong to this tenant scope or was changed": wrong scope, other root key, or corruption.

## 8. Test evidence
Domain XI rows CAP-1602..1605, 1607 (`grid_xi_tenant_*`). Run folder listed in
[fourth-mode-verification.md](fourth-mode-verification.md).
