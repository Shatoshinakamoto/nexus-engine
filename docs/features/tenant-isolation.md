# Multi-tenant namespace and key isolation (fourth mode "tenant" quality)

Added 2026-12-08. Code: `crates/nexus-runtime/src/tenancy.rs`. Shared by every fourth mode domain's
"Multi-Tenant Namespace & Hardware Key Isolation Boundary" profile rows.

## 1. Overview
A subsystem that uses this module scopes what it stores for a caller by `(tenant_id, workspace_id)`. One tenant can
neither read, collide with nor guess another tenant's entries. In the runtime program the workspaces routes use it
(`POST /v1/nexus/workspaces/create`, `/put` and `/get`). The tenant headers of the other `/v1/nexus/` routes use a
separate and simpler name scope (section 2). Data that neither of the two covers is not separated by tenant.

## 2. How it works
- `RootKey`: 32 bytes from the OS CSPRNG, stored owner-only (`load_or_create`), Debug redacted.
- `ScopeKeys::derive(root, scope)`: two HMAC-SHA256 keys per scope (naming and sealing), length-prefixed labels.
- `namespaced(key)`: `t:` + hex HMAC of the logical key, so the same logical key differs per scope.
- `seal` / `open`: AES-256-GCM (ring), fresh random nonce, the scope as associated data: a blob moved to another
  scope or changed by one byte fails to open.
- `TenantVault`: put/get through `ScopeKeys`; cross-scope reads return nothing.
- Workspaces routes: the caller names `tenant_id` and `workspace` in the JSON body. The root key is
  `<models folder>/.workspaces/tenancy.key` (`src/xiv_routes2.rs`). Only its owner can look into the `.workspaces`
  folder; a folder that an older version left readable to others is made private at the next `workspaces/create`.
- Tenant headers: a request under `/v1/nexus/` may carry `x-nexus-tenant` and optionally `x-nexus-workspace` (1 to 128
  characters of `[A-Za-z0-9._:-]`; any other tenant name is answered with 400 `tenant_invalid`). The request layer
  (`src/xiv_layer.rs`) turns them into its own HMAC-SHA256 name scope, with a secret it makes anew at every start. That
  scope covers idempotency keys, budget names, recorded answers and sweep ids, and it gives `convert/stream`,
  `harvest/teacher` and `chimera/graft` a model folder per tenant. It does not use the keys or the vault of this module.
  Details: [fourth-mode-domain-xiv-quality-layer.md](fourth-mode-domain-xiv-quality-layer.md).

## 3. How it is secure
CWE-639 / NIST AC-4 (cross-scope reads impossible by construction and by AEAD binding), NIST SC-12/SC-13
(HMAC-SHA256 KDF, AES-256-GCM; FIPS 140-3 approved algorithms, implementation not FIPS-validated), CWE-330 (OS
CSPRNG), CWE-732 (a new key file is readable by its owner only: mode 0600 on Unix, a protected access list on
Windows; an existing key file that another account can read or change is refused), CWE-20 (ids `[a-z0-9_-]{1,64}`), CWE-400 (16 MiB values, 2^20 entries), CWE-532 (keys never printed).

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
- A tenant name is not a login. The caller chooses it, in the body or in the header, and the server does not check who
  may use it. Anyone who may call the management routes can name any tenant, so give people who must be kept apart
  their own runtime.
- The header's name scope lasts until the runtime stops, because its secret is new at every start. After a restart the
  same tenant name gives another scope and another model folder.
- Workspace values survive a restart: `workspaces/get` reads the sealed value from the workspace's `state.db` when it is
  not in memory. A value that was changed in the database is refused (CWE-345).
- A key file that an older version made on Windows has the permissions it got from its folder. If they let another
  account in, the key is refused since 2026-12-26 and nothing is opened with it.

## 7. Troubleshooting
- "cannot make the workspaces folder private": the drive or share of the models folder does not let NEXUS limit who can
  read a folder. Use a models folder on a local drive.
- "tenant and workspace ids must match": use lower-case letters, digits, `_` or `-`.
- "tenancy root key file is not private to its owner": another account of the computer can read or change
  `tenancy.key`. Treat it as copied: stop the runtime and move the file away; a new key is made at the next use.
  Values that were sealed with the old key can then no longer be opened.
- "sealed value does not belong to this tenant scope or was changed": wrong scope, other root key, or corruption.

## 8. Test evidence
Domain XI rows CAP-1602..1605, 1607 (`grid_xi_tenant_*`). Run folder listed in
[fourth-mode-verification.md](fourth-mode-verification.md).
