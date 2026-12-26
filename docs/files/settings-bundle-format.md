# Settings bundle, code, envelope and share-store formats

Written and read by `claude-rust/core/src/settings_bundle.rs`, `settings_pack.rs` and `settings_share.rs`
(NEXUS Desktop **Settings › Backup** and [`nexus-settings`](../commands/nexus-settings.md)); the relay side is
`P2P-AI-Gateways/Go/internal/gateway/settings_shares.go` in P2P-AI. Added 2026-12-07 by the thread "Add project
settings export and share codes" at the owner's request. Feature page:
[`features/settings-export-and-share.md`](../features/settings-export-and-share.md).

Change these formats only with a new version number; old readers must refuse what they do not know.

## 1. Bundle (`nexus-settings/1`, JSON)

```json
{
  "format": "nexus-settings/1",
  "profile": "redacted",
  "createdAt": "2026-12-07T05:00:00.000Z",
  "app": "nexus-settings 0.1.0",
  "sections": {
    "desktopConfig": { "version": 1, "chat": { "defaultModel": "qwen2.5-7b-instruct" }, "modelRoots": [] },
    "routing": { "mode": "auto" },
    "projects": [{
      "name": "Demo", "description": "", "instructions": "Follow CLAUDE.md.", "knowledge": [], "repos": [],
      "docsFolder": "docs", "workspaces": [],
      "credits": [{ "name": "…", "kind": "…", "licence": "…", "url": "https://…", "note": "" }],
      "checks": [{ "name": "tests", "argv": ["cargo", "test"], "workdir": "", "timeoutSecs": 600 }],
      "coordinator": { "schema": "nexus-coord-portable/1", "rules": [], "settings": {}, "resources": [], "memory": [] },
      "documenter": { "schema": "…", "enabled": false, "docsDir": "docs", "historyDir": "HistoryTest",
                      "privacy": "private", "autoDraft": false, "summaryDays": 7 }
    }],
    "connections": { "v": 1, "items": [{ "id": "home", "kind": "p2p-ai", "baseUrl": "https://gw.example.net", "secret": "GW_KEY" }] },
    "localConnectors": { "v": 1, "items": [] },
    "memory": { "files": [{ "path": "memory/MEMORY.md", "text": "…" }] }
  },
  "secrets": { "names": ["OPENROUTER_KEY"], "envelope": "NXS:… (passphrase envelope)" },
  "notes": ["…"],
  "redactions": { "R06": 1 }
}
```

| Key | Type | Required | Notes |
|---|---|---|---|
| `format` | string | yes | Exactly `nexus-settings/1`; anything else is refused. |
| `profile` | `full` \| `redacted` | yes | Informational on import. |
| `sections.*` | object | no | Only the seven names above; unknown keys are dropped by `check`. |
| `sections.desktopConfig.services.runtime.args` | list of strings | no | Without the start options that fit only one computer (`--cpu-threads`, `--ram-budget-mb`, `--gpu-share-pct`, `--max-concurrent-models`, `--bench-pick-key`, `--bench-pick-results`). An import ignores them in an older file and says so in the plan. |
| `projects[].checks` | array | no | Never carry an approval; the receiver approves each check. |
| `connections` | object | no | No on switch; secret **names** only. |
| `memory.files[].path` | string | no | Must match the `docs/project-memory` layout; other paths are dropped. |
| `secrets` | object or null | no | `names` + `envelope` code (KDF 3, passphrase); values never in clear. Null unless `--include-secrets`. |

Caps: 4 MiB per bundle, 200 memory files of at most 64 KiB, 64 secrets.

## 2. Packed form (`NXS`) and offline code

Header 15 bytes: `"NXS"`, version `1`, codec (0 stored, 1 deflate, 2 deflate + dictionary, 3 context mixing +
dictionary), passes (1..64), dictionary id (0 = none, 1 = v1, 2 = v2; must be 0 for codecs 0-1 and 1-2 for codecs 2-3), plain length (u32 LE, at most 8 MiB), first 4 bytes of the
SHA-256 of the plain bytes. The payload follows. Reading checks length and hash after decoding.

Offline code: `NXS:` + Crockford base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`) of a packed form or an envelope.
All characters are in the QR alphanumeric set; readers accept lower case and ignore spaces and dashes.

## 3. Envelope (`NXE`)

Header 25 bytes: `"NXE"`, version `1`, KDF id, PBKDF2 rounds (u32 LE), 16-byte random salt; then a 12-byte random
IV and AES-256-GCM ciphertext + tag. The header is the associated data.

| KDF id | Key material | Used for |
|---|---|---|
| 1 | share token | share codes |
| 2 | share token + PBKDF2-SHA256(passphrase, salt, rounds) | share codes with a passphrase or secrets |
| 3 | PBKDF2-SHA256(passphrase, salt, rounds) | `code --encrypt`, the `secrets` field |

Key = HKDF-SHA256(salt, material, info `nexus-settings envelope v1 aes-256-gcm`). Rounds: 0 for KDF 1, otherwise
600,000 written, at least 600,000 and at most 10,000,000 accepted.

## 4. Share token and lookup id

Token: 8 or 16 random bytes from the OS CSPRNG, shown as lower-case hex in groups of four (`30b6-f63d-9ad3-c973`).
Lookup id: first 16 bytes of SHA-256(`nexus-settings share id v1\0` ‖ token), as 32 hex digits. Stores see only
the lookup id.

## 5. Folder store

Default `<data>/shares/`; any folder with `--store`. Per share: `<id>.nxe` (the envelope) and `<id>.json`:
`{ "v": 1, "createdAt": unix seconds, "expiresAt": unix seconds, "maxUses": n (0 = until expiry), "uses": n,
"revokeHash": hex SHA-256 of the revoke token }`. Files are written atomically, owner-only where the OS supports it; expired
and used-up shares are deleted when read and by `sweep`.

## 6. Relay protocol v1

| Request | Headers | Answers |
|---|---|---|
| `PUT {base}/v1/settings-shares/{id}` body = envelope (<= 256 KiB on P2P-AI, 4 MiB client cap) | `X-Share-Expires`, `X-Share-Max-Uses`, `X-Share-Revoke-Hash`; `Authorization: Bearer` in keys mode | 201, 400 bad input, 401 key needed, 409 id taken, 413 too large, 429 rate limit |
| `GET {base}/v1/settings-shares/{id}` | bearer in keys mode | 200 envelope (counts one use), 404 |
| `DELETE {base}/v1/settings-shares/{id}` | `X-Share-Revoke-Token`; bearer in keys mode | 204, 403 wrong token, 404 |

## 6b. Home network lookup protocol v1 (`settings_lan.rs`)

| Message | Transport | Bytes |
|---|---|---|
| Query | UDP to 239.255.73.88:47731, multicast TTL 1 (or unicast with `--lan-target`) | `"NXSQ"`, version `1`, lookup id (16 bytes), random nonce (8) = 29 |
| Answer | UDP back to the sender | `"NXSA"`, version `1`, the nonce, TCP port (u16 BE) = 15 |
| Fetch | TCP to the answering address and port | `"NXSG"`, version `1`, lookup id (16) = 21 |
| Fetch reply | same TCP connection | status (1 found, 0 gone), length (u32 BE, <= 4 MiB), envelope |

Wrong length, magic, version or a sender that is not private, loopback or link-local IPv4 is dropped without an
answer. The importer ignores answers whose nonce or sender does not match and stops at the first good envelope.
Each fetch counts one use of the share in the folder store. Caps: 30 answers per sender per minute, 8 fetches at
once, 2 s per read or write.

## 7. Changing these formats

Any change needs a new version (`nexus-settings/2`, header version 2, dictionary id 2) and a reviewer from the
security side; old versions stay readable. Misconfiguration risks: accepting fewer PBKDF2 rounds weakens
passphrase envelopes; accepting unknown sections lets a file change stores the plan does not show.
