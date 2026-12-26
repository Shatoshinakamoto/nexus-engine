# Trusted publishers and votes (`share/publishers.json`, `share/votes.json`)

Written and read by `crates/nexus-runtime/src/share_publishers.rs` and `share_vote.rs` (community sharing hub plan rows
CSH-54, CSH-57 and CSH-50). They live in `<swarm folder>/share/`. Feature page:
[features/community-sharing-hub.md](../features/community-sharing-hub.md), sections 4j and 4k. Security references:
CWE-20, CWE-200, CWE-345, CWE-362, CWE-400, CWE-636, CWE-732, NIST AC-3, NIST SI-7.

Both files are made by the person's own choices, one entry per choice. NEXUS adds no entry of its own: a fresh install has
neither file. No file is sent anywhere.

## `publishers.json`

```json
{"trusted": [
  {"key": "<64 hex characters>", "name": "Ada", "since": "2026-12-26T14:00:00Z", "seen": "2026-12-26T14:00:00Z"}]}
```

| Field | Type | Allowed | What it is for |
|---|---|---|---|
| `key` | text | 64 small hex digits | the Ed25519 key that signs the listings. The key is the identity |
| `name` | text | at most 60 characters, no control or direction characters; may be empty | your own label |
| `since` | text | a UTC time | when you trusted the key |
| `seen` | text | a UTC time | listings that arrived later count as new |

At most 256 keys and 256 KiB. Add or remove an entry with "Trust this publisher" and "Stop trusting", or with
`POST /v1/nexus/swarm/share/publishers`. Only the owner of the computer decides about entries.

## `votes.json`

A map from the address of an item to what this computer knows about it.

| Field | Type | What it is for |
|---|---|---|
| `tried[]` | list | what the item was used with here: `with` (`sha256:<model file>`, for an adapter) and `label` (the model's name for your own screen, never sent) |
| `given[]` | list | the votes given here: `works`, `with`, `at` (seconds since 1970) |
| `counts[]` | list | the last counts from the hub, counted here: `with`, `works`, `broken` |
| `asked`, `touched` | number | when the hub was asked last, and when the entry was last changed (seconds since 1970) |

Limits: 1,000 items (the oldest go first), 16 models per item, 32 counted pairs per item, 16 MiB.

## Security

| Risk | Control |
|---|---|
| Somebody else on the computer reads whom you trust or what you used | both files are readable for your account only (CWE-732) |
| A name in a listing is taken for a trusted publisher | only the whole key is compared (CWE-345) |
| A damaged file silently becomes an empty one | it is an error (`publishers_unreadable`, `votes_unreadable`); nothing is written over it (CWE-636) |
| A listed key does harm | trusting skips no check. Remove the key if it was stolen |

## Repair

Stop NEXUS, move the damaged file to another place and start NEXUS again. Without `publishers.json` you trust nobody.
Without `votes.json` the votes on the hub stay, but this computer no longer knows which items you used, so an item must be
used once more before you can vote on it.
